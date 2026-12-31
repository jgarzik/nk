//! Correlation vectors: the rules of
//! [`RtlInitializeCorrelationVector`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializecorrelationvector),
//! `RtlIncrementCorrelationVector` and `RtlExtendCorrelationVector`.
//!
//! A vector is text: a base of base-64 digits, then numbers, each after a
//! dot. Extending adds a number, incrementing adds one to the last. Where
//! Microsoft's pages stop, the rules are what `ntdll.dll` of Windows 10
//! 19045.2006 answered (`oracle/user/rtl-more.txt`):
//!
//! - a text longer than its version allows is left alone, and so is one
//!   the change would make longer than that;
//! - nothing looks at the base;
//! - the last number is read as `%d` reads one (space, a sign, digits up
//!   to the first other character, wrapping at 32 bits) and written back
//!   as a signed number, so the one after 4294967294 is `-1`.

/// The characters a vector's text has room for, its terminator included
/// (`RTL_CORRELATION_VECTOR_STRING_LENGTH` + 1).
pub const TEXT: usize = 129;

/// The longest text of a vector of `version`; `None` for a version there
/// is not.
fn longest(version: u8) -> Option<usize> {
    match version {
        1 => Some(63),
        2 => Some(127),
        _ => None,
    }
}

fn length(text: &[u8; TEXT]) -> usize {
    text.iter().position(|&c| c == 0).unwrap_or(TEXT)
}

/// The text of a new vector whose base is made of `guid`, or `None` for a
/// `version` there is not: 96 bits of the GUID in version 1, all of them
/// in version 2, then `.0`.
pub fn initialize(version: i32, guid: &[u8; 16]) -> Option<([u8; TEXT], usize)> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digits = match version {
        1 => 16,
        2 => 22,
        _ => return None,
    };
    let mut text = [0; TEXT];
    for (at, c) in text[..digits].iter_mut().enumerate() {
        let bit = at * 6;
        let pair = [guid[bit / 8], guid.get(bit / 8 + 1).copied().unwrap_or(0)];
        let value = u16::from_be_bytes(pair) >> (10 - bit % 8) & 63;
        *c = DIGITS[usize::from(value)];
    }
    text[digits..digits + 2].copy_from_slice(b".0");
    Some((text, digits + 2))
}

/// Add one to the last number of a vector; whether it was done.
pub fn increment(version: u8, text: &mut [u8; TEXT]) -> bool {
    let length = length(text);
    let Some(longest) = longest(version).filter(|&longest| length <= longest) else {
        return false;
    };
    let Some(dot) = text[..length].iter().rposition(|&c| c == b'.') else {
        return false;
    };
    let mut rest = &text[dot + 1..length];
    while let [9..=13 | b' ', after @ ..] = rest {
        rest = after;
    }
    let negative = rest.first() == Some(&b'-');
    if let [b'-' | b'+', after @ ..] = rest {
        rest = after;
    }
    let digits = rest.iter().take_while(|c| c.is_ascii_digit());
    if digits.clone().next().is_none() {
        return false;
    }
    let value = digits.fold(0u32, |value, &c| {
        value.wrapping_mul(10).wrapping_add(u32::from(c - b'0'))
    });
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    let next = value.wrapping_add(1).cast_signed();

    // Its digits, last first, and its sign.
    let (mut number, mut count) = ([0u8; 11], 0);
    let mut left = next.unsigned_abs();
    loop {
        number[count] = b'0' + (left % 10) as u8;
        count += 1;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    if next < 0 {
        number[count] = b'-';
        count += 1;
    }
    if dot + 1 + count > longest {
        return false;
    }
    text[dot + 1..].fill(0);
    for (to, &c) in text[dot + 1..].iter_mut().zip(number[..count].iter().rev()) {
        *to = c;
    }
    true
}

/// Add `.0` to a vector; whether it was done.
pub fn extend(version: u8, text: &mut [u8; TEXT]) -> bool {
    let length = length(text);
    if longest(version).is_none_or(|longest| length + 2 > longest) {
        return false;
    }
    text[length..length + 3].copy_from_slice(b".0\0");
    true
}
