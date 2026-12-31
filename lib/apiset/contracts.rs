//! Windows 10 22H2 (19045.2006) API-Set Schema v6 contract-to-host table.
//!
//! Contains the 890 API-set contract mappings (`api-ms-*` and `ext-ms-*`)
//! and host-specific alias overrides used to build the read-only
//! `API_SET_NAMESPACE` mapped into every user-mode process (`PEB.ApiSetMap`).
//!
//! Derived from Windows 10 22H2 `Windows/System32/apisetschema.dll`
//! (SHA-256 `c9da9efa9292018a9bc7503c66b391b078cb25377cce2afe78cff0a3cb9203e0`,
//! extracted via `tools/extract_winvm_data.py` into
//! `~/.cache/nk/extracted/apisetschema.dll` because Microsoft's public symbol
//! server does not serve this resource-only DLL). Verified entry-for-entry
//! against the extracted `.apiset` section by
//! `crate::lib::apiset::tests::reference_apisetschema_matches_parser_and_rebuilds_equivalently`
//! (fail-closed under `NK_REQUIRE_WINVM=1`).

use super::{Entry, Host};

pub(crate) static CONTRACTS: &[Entry<'static>] = &[
    Entry {
        name: "api-ms-onecoreuap-print-render-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "printrenderapihost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-appmodel-identity-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-appmodel-runtime-internal-l1-1-7",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-appmodel-runtime-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-appmodel-state-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-appmodel-state-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-appmodel-unlock-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-base-bootconfig-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-base-util-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-composition-redirection-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dwmredir.dll",
        }],
    },
    Entry {
        name: "api-ms-win-composition-windowmanager-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "udwm.dll",
        }],
    },
    Entry {
        name: "api-ms-win-containers-cmclient-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmclient.dll",
        }],
    },
    Entry {
        name: "api-ms-win-containers-cmclient-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmclient.dll",
        }],
    },
    Entry {
        name: "api-ms-win-containers-cmdiagclient-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmclient.dll",
        }],
    },
    Entry {
        name: "api-ms-win-containers-cmservicingclient-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmclient.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-apiquery-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdll.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-apiquery-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-appcompat-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-appinit-l1-1-0",
        sealed: true,
        hosts: &[
            Host {
                alias: "",
                target: "kernel32.dll",
            },
            Host {
                alias: "kernel32.dll",
                target: "kernelbase.dll",
            },
        ],
    },
    Entry {
        name: "api-ms-win-core-atoms-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-backgroundtask-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-bicltapi-l1-1-5",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "bi.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-biplmapi-l1-1-5",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-biptcltapi-l1-1-7",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-calendar-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-com-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-com-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "coml2.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-com-midlproxystub-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-com-private-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-com-private-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-com-private-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-comm-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-ansi-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-l2-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-l3-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-console-l3-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-crt-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdll.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-crt-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-datetime-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-debug-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-debug-minidump-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dbgcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-delayload-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-enclave-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-errorhandling-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-featurestaging-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-fibers-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-fibers-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-file-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-file-ansi-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-file-fromapp-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.onecore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-file-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-file-l1-2-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-file-l2-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-firmware-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-guard-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-handle-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-heap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-heap-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-heap-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-heap-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-interlocked-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-interlocked-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-io-l1-1-1",
        sealed: true,
        hosts: &[
            Host {
                alias: "",
                target: "kernel32.dll",
            },
            Host {
                alias: "kernel32.dll",
                target: "kernelbase.dll",
            },
        ],
    },
    Entry {
        name: "api-ms-win-core-job-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-job-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-kernel32-legacy-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-kernel32-legacy-l1-1-6",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-kernel32-private-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-largeinteger-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-libraryloader-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-libraryloader-l1-2-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-libraryloader-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-libraryloader-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-l1-2-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-obsolete-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-obsolete-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localization-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-localregistry-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-marshal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-memory-l1-1-7",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-misc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-multipleproviderrouter-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mpr.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-namedpipe-ansi-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-namedpipe-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-namedpipe-l1-2-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-namespace-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-namespace-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-normalization-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-path-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-pcw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-perfcounters-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-perfcounters-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-privateprofile-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processenvironment-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processenvironment-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processenvironment-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processsecurity-l1-1-0",
        sealed: true,
        hosts: &[
            Host {
                alias: "",
                target: "kernel32.dll",
            },
            Host {
                alias: "kernel32.dll",
                target: "kernelbase.dll",
            },
        ],
    },
    Entry {
        name: "api-ms-win-core-processsnapshot-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processthreads-l1-1-4",
        sealed: true,
        hosts: &[
            Host {
                alias: "",
                target: "kernel32.dll",
            },
            Host {
                alias: "kernel32.dll",
                target: "kernelbase.dll",
            },
        ],
    },
    Entry {
        name: "api-ms-win-core-processtopology-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processtopology-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processtopology-obsolete-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-processtopology-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-profile-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psapi-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psapi-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psapiansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-app-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-appnotify-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-info-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "appsruprov.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-key-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-plm-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-plm-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-plm-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-rtimer-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-psm-tc-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-quirks-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-realtime-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registry-fromapp-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "reguwpapi.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registry-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registry-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registry-l2-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registry-l2-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registry-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-registryuserspecific-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-rtlsupport-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdll.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-rtlsupport-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdll.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-shlwapi-legacy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-shlwapi-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-shlwapi-obsolete-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-shutdown-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-shutdown-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-sidebyside-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-sidebyside-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-slapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "clipc.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-state-helpers-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-string-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-string-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-string-obsolete-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-stringansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-stringloader-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-synch-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-synch-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-synch-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-sysinfo-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-sysinfo-l1-2-6",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-sysinfo-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-systemtopology-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-textinput-client-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "textinputframework.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-threadpool-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-threadpool-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-threadpool-legacy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-threadpool-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-timezone-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-timezone-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-toolhelp-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-ums-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-url-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-util-l1-1-1",
        sealed: true,
        hosts: &[
            Host {
                alias: "",
                target: "kernel32.dll",
            },
            Host {
                alias: "kernel32.dll",
                target: "kernelbase.dll",
            },
        ],
    },
    Entry {
        name: "api-ms-win-core-version-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-version-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-versionansi-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-windowsceip-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-windowserrorreporting-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-error-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-errorprivate-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-propertysetprivate-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wintypes.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-registration-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-robuffer-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wintypes.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-roparameterizediid-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-winrt-string-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-wow64-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-xstate-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdll.dll",
        }],
    },
    Entry {
        name: "api-ms-win-core-xstate-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-coremessaging-host-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-coreui-secruntime-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-crt-conio-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-convert-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-environment-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-filesystem-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-heap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-locale-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-math-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-multibyte-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-process-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-runtime-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-stdio-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-string-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-time-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-crt-utility-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ucrtbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-deprecated-apis-advapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-deprecated-apis-legacy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-deprecated-apis-legacy-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-deprecated-apis-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-devices-config-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cfgmgr32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-devices-query-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cfgmgr32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-devices-swdevice-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cfgmgr32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-advapi32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-advapi32-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-advapi32-l3-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntmarta.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-advapi32-l4-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-kernel32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-kernel32-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-normaliz-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-ole32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "combase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-shell32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-shlwapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-shlwapi-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-user32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-downlevel-version-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-dwmapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dwmapi.dll",
        }],
    },
    Entry {
        name: "api-ms-win-dx-d3dkmt-l1-1-6",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-classicprovider-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-consumer-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-controller-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-legacy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-provider-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventing-tdh-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tdh.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventlog-legacy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-eventlog-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-gaming-deviceinformation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-gaming-expandedresources-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gamemode.dll",
        }],
    },
    Entry {
        name: "api-ms-win-gaming-tcui-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gamingtcui.dll",
        }],
    },
    Entry {
        name: "api-ms-win-gdi-dpiinfo-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-gdi-internal-uap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ham-apphistory-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "api-ms-win-http-time-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-input-ie-interactioncontext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-legacy-shlwapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-joystick-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmm.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-mci-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmm.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-misc-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmmbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-misc-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmm.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-mme-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmmbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-playsound-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmm.dll",
        }],
    },
    Entry {
        name: "api-ms-win-mm-time-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-net-isolation-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "firewallapi.dll",
        }],
    },
    Entry {
        name: "api-ms-win-networking-interfacecontexts-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ondemandconnroutehelper.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ngc-serialization-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ngckeyenum.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ntuser-ie-message-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ntuser-ie-window-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ntuser-ie-wmpointer-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ntuser-rectangle-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ntuser-sysparams-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-obsolete-localization-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-obsolete-psapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-obsolete-shlwapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ole32-ie-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-oobe-notification-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-perf-legacy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-power-base-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "powrprof.dll",
        }],
    },
    Entry {
        name: "api-ms-win-power-limitsmanagement-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "powrprof.dll",
        }],
    },
    Entry {
        name: "api-ms-win-power-setting-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "powrprof.dll",
        }],
    },
    Entry {
        name: "api-ms-win-ro-typeresolution-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wintypes.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-minuser-private-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-navigation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-clipboard-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-draw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-powermanagement-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-private-l1-1-10",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-shell-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-synch-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-window-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-winevent-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-wmpointer-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ntuser-wmpointer-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-ole32-clipboard-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-session-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-rtcore-session-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-security-accesshlpr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-activedirectoryclient-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-appcontainer-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-audit-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-base-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-base-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-base-l1-2-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-base-private-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-capability-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-cpwl-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-credentials-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-credentials-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-cryptoapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cryptsp.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-grouppolicy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-isolatedcontainer-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-isolationapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-isolationapi-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-isolationpolicy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-isolationpolicy-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-logon-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-lsalookup-ansi-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-lsalookup-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-lsalookup-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-lsapolicy-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-provider-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-provider-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntmarta.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-sddl-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-sddl-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-sddl-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-sddlparsecond-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-systemfunctions-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-security-trustee-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-core-ansi-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-core-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-management-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-management-l2-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-private-l1-1-5",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-private-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-winsvc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-service-winsvc-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sechost.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-comhelpers-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-obsolete-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-path-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-registry-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-scaling-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-stream-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-stream-winrt-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-sysinfo-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-taskpool-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-thread-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shcore-unicodeansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-associations-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-changenotify-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-dataobject-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-namespace-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-shdirectory-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shcore.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-shell32legacy-shdirectory-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "api-ms-win-shell-shellcom-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shell-shellfolders-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shlwapi-ie-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shlwapi.dll",
        }],
    },
    Entry {
        name: "api-ms-win-shlwapi-winrt-storage-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shlwapi.dll",
        }],
    },
    Entry {
        name: "api-ms-win-stateseparation-helpers-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernelbase.dll",
        }],
    },
    Entry {
        name: "api-ms-win-storage-exports-external-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-storage-exports-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "api-ms-win-winrt-search-folder-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.search.dll",
        }],
    },
    Entry {
        name: "api-ms-win-wsl-api-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wslapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-mf-pal-l2-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-net-eap-sim-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "eapsimextdesktop.dll",
        }],
    },
    Entry {
        name: "ext-ms-net-vpn-soh-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "vpnsohdesktop.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appchromeapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appdefaults-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appmodel-emclient-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appmodel-emsvcs-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appmodel-pacmanclient-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appmodel-staterepository-cache-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.staterepositorycore.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appmodel-staterepository-internal-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.staterepositoryclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-appmodel-tdlmigration-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tdlmigration.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-comp-dwmmonitor-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-dcomp-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dcomp.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-defaultdiscovery-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-hcap-svf-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "svf.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-hlink-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "hlink.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-hnetcfg-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "hnetcfgclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-ipnathlp-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ipnathlpclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-mpc-input-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "hologramcompositor.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-orientation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-security-antitheft-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-service-devicedirectory-antitheft-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ddcantitheftapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-service-devicedirectory-claims-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ddcclaimsapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-shellchromeapi-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-shellremindersapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-onecore-shlwapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shlwapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-onecore-spectrumsyncclient-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "spectrumsyncclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-adsi-activeds-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "activeds.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-auth-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-encryptedfile-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-eventlog-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-eventlog-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-hwprof-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-idletask-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-lsa-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-msi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-npusername-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-ntmarta-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-psm-app-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-registry-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-safer-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-advapi32-shutdown-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "advapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appcompat-aeinv-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "aeinv.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appcompat-aepic-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "aepic.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appcompat-apphelp-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "apphelp.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appcompat-pcacli-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "pcacli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-activation-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "activationmanager.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-appcontainerpath-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-appexecutionalias-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "apisethost.appexecutionalias.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-datasharingservice-extensions-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-daxcore-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "daxexec.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-deployment-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-deploymentvolumes-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-opc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "opcservices.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-restrictedappcontainer-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-state-ext-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-usercontext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-appmodel-viewscalefactor-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-appxdeploymentclient-appxdeploy-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "appxdeploymentclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-appxdeploymentclient-appxdeployonecore-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "appxdeploymentclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-audiocore-coreaudiopolicymanager-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "coreaudiopolicymanagerext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-audiocore-pal-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-audiocore-policymanager-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-audiocore-spatial-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-authz-claimpolicies-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "authz.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-authz-context-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "authz.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-authz-remote-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "logoncli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-base-psapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "psapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-base-rstrtmgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rstrtmgr.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-biometrics-winbio-core-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winbio.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-biometrics-winbio-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winbio.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-biometrics-winbio-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winbioext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-biometrics-winbio-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winbioext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-bluetooth-apis-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "bluetoothapis.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-bluetooth-apis-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "bluetoothapis.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-branding-winbrand-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winbrand.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-branding-winbrand-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winbrand.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-casting-device-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-casting-lockscreen-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "miracastreceiverext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-casting-receiver-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "hubuiext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-casting-shell-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "castingshellext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ci-management-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "manageci.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ci-xbox-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-cloudap-tbal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-clouddomainjoin-usermanagement-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-cluster-clusapi-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "clusapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-cluster-resutils-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "resutils.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-cmd-util-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmdext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-cng-rng-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "bcryptprimitives.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-apartmentrestriction-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-com-clbcatq-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "clbcatq.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-coml2-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "coml2.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-ole32-l1-1-5",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-ole32-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-psmregister-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-psmregister-l1-2-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-psmregister-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-com-suspendresiliency-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-composition-ghost-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dwmghost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-composition-holographic-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "hologramcompositor.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-composition-init-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dwminit.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-compositor-hosting-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ism.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-compositor-hosting-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ism.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-containers-policymanagercli-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-app-package-registration-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-app-package-volume-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-container-init-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-dhcp6client-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-game-streaming-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gamestreamingext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-iuri-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "urlmon.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-licensemanager-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-pkeyhelper-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "pkeyhelper.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-psm-bi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "bisrv.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-psm-extendedresourcemode-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-psm-service-l1-1-5",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "psmserviceexthost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-resourcemanager-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-resourcemanager-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-resourcepolicy-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "resourcepolicyclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-resourcepolicyserver-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "resourcepolicyserver.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-stateseparationext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-storelicensing-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "licensemanagerapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-storelicensing-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "licensemanagerapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-base-export-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-baseinit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-common-export-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-common-input-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-common-inputrim-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-common-user-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-dcomp-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-ddccigdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-dxgdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-dxgk-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxgkrnl.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-flipmgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxgkrnl.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-full-export-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-full-float-export-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-fulldcompbase-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-fulldwm-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-fullgdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-fulluser-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-fulluser64-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-fulluserbase-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-gdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-input-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-inputmit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-inputrim-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-mindwm-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-mininput-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-mininputmit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-mininputmitbase-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-minuser-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-opmgdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-surfmgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxgkrnl.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-tokenmgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxgkrnl.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-user-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-userdisplay-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kbase.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-win32k-userinit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32k.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-core-winrt-remote-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-winsrv-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winsrvext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-core-winsrv-min-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-core-xbrm-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-coreui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-coreui-navshutdown-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "navshutdown.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-crypto-xbox-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-deployment-productenumerator-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "productenumerator.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-desktopappx-l1-1-6",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "daxexec.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-devmgmt-dm-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dmapisetextimpldesktop.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-devmgmt-policy-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "policymanager.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-direct2d-desktop-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "direct2ddesktop.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-domainjoin-netjoin-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "netjoin.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dot3-grouppolicy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dot3gpclnt.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-driver-setup-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "drvsetup.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-drvinst-desktop-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "newdev.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dwmapi-ext-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dwmapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dwmapidxgi-ext-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dwmapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dx-d3d9-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "d3d9.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dx-d3dkmt-dxcore-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dx-d3dkmt-gdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dx-ddraw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ddraw.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dx-dinput8-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dinput8.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dxcore-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-dxcore-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dxcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-edputil-policy-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "edputil.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-els-elscore-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "elscore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-eventing-pdh-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "pdh.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-eventing-rundown-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "etwrundown.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-eventing-tdh-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tdh.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-eventing-tdh-priv-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tdh.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-familysafety-childaccount-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "familysafetyext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-feclient-encryptedfile-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "feclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-firewallapi-webproxy-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "firewallapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-font-fontgroups-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "fontgroupsoverride.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-fs-clfs-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "clfs.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-fs-cscapi-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cscapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-fs-vssapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "vssapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-fsutilext-ifsutil-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "fsutilext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-fsutilext-ulib-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "fsutilext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-fveapi-query-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "fveapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gaming-gamechatoverlay-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gamechatoverlayext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gaming-xblgamesave-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "xblgamesaveext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gaming-xinput-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "xinputuap.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-clipping-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-dc-create-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-dc-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-devcaps-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-draw-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-font-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-gdiplus-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdiplus.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-internal-desktop-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-internal-uap-init-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-metafile-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-path-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-print-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-render-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-rgn-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gdi-wcs-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-globalization-input-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "globinputhost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gpapi-grouppolicy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gpapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gpsvc-grouppolicy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gpsvc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gui-dui70-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "dui70.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gui-ieui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ieui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-gui-uxinit-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "uxinit.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-hostactivitymanager-hostidstore-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-compute-l1-1-1",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-compute-l1-2-1",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-computenetwork-l1-1-0",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-computestorage-l1-1-0",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-devicevirtualization-l1-1-1",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-devicevirtualization-l1-2-0",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-hgs-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "vmhgs.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-hvemulation-l1-1-0",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "winhvemulation.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-hyperv-hvplatform-l1-1-3",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "winhvplatform.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ie-textinput-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-imm-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "imm32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-appcompat-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-datetime-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-elevation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-errorhandling-l1-1-0",
        sealed: true,
        hosts: &[
            Host {
                alias: "",
                target: "kernel32.dll",
            },
            Host {
                alias: "kernel32.dll",
                target: "faultrep.dll",
            },
        ],
    },
    Entry {
        name: "ext-ms-win-kernel32-file-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-localization-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-package-current-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-package-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-process-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-quirks-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-registry-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-sidebyside-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-transacted-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernel32-windowserrorreporting-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kernelbase-processthread-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kernel32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-kioskmode-config-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-mapi-mapi32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mapistub.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-media-avi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "avifil32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mf-vfw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mfvfw.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mininput-cursorhost-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "inputhost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mininput-extensions-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-mininput-inputhost-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "inputhost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mininput-inputhost-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "inputhost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mininput-inputhost-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "inputhost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mininput-systeminputhost-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ism.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mm-io-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winmmbase.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mm-msacm-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msacm32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mm-pehelper-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mf.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mm-wmvcore-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wmvcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-moderncore-win32k-base-ntgdi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-moderncore-win32k-base-ntuser-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32kfull.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-moderncore-win32k-base-sysentry-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "win32k.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-mpr-multipleproviderrouter-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mprext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-mrmcorer-resmanager-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mrmcorer.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-msa-device-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-msa-ui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msauserext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-msa-user-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msauserext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-msi-misc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-msiltcfg-msi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msiltcfg.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-msimg-draw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msimg32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-cmvpn-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmintegrator.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-httpproxyext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "httpprxc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-isoext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "firewallapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-netbios-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "netbios.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-netshell-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "netshell.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-nfdapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ndfapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-net-vpn-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-netprovision-netprovfw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "netprovfw.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-iphlpsvc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-mpssvc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-ncsiuserprobe-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-nlaapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "nlaapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-radiomonitor-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.devices.radios.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-teredo-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.networking.connectivity.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-wcmapi-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wcmapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-winipsec-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winipsec.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-wlanapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wlanapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-wlanstorage-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-networking-xblconnectivity-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-newdev-config-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "newdev.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-nfc-semgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "semgrsvc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntdsa-activedirectoryserver-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdsa.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntdsapi-activedirectoryclient-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntdsapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-clipsp-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "clipsp.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-dg-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-kcminitcfg-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cmimcext.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-ksecurity-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-ksr-l1-1-3",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-processparameters-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-stateseparation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-tm-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tm.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-trace-l1-1-0",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-ucode-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntosext.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-vmsvc-l1-1-0",
        sealed: false,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-ntos-werkernel-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "werkernel.sys",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-caret-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-chartranslation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-dc-access-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-dialogbox-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-draw-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-gui-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-gui-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-gui-l1-3-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-keyboard-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-keyboard-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-keyboard-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-menu-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-message-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-misc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-misc-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-misc-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-misc-l1-5-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-misc-l1-6-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-mit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-mouse-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-powermanagement-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-private-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-private-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-private-l1-3-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-private-l1-4-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-private-l1-5-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-rawinput-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-rectangle-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-rim-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-rim-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-rotationmanager-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-server-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-string-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-synch-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-sysparams-ext-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-touch-hittest-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-uicontext-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-window-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-windowclass-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-windowstation-ansi-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ntuser-windowstation-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-odbc-odbc32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "odbc32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ole32-bindctx-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ole32-ie-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ole32-oleautomation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ole32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-oleacc-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "oleacc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-onecore-shutdown-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "twinapi.appcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-oobe-query-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-parentalcontrols-setup-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wpcapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-perception-device-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "perceptiondevice.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-pinenrollment-enrollment-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "pinenrollmenthelper.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-printer-prntvpt-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "prntvpt.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-printer-winspool-core-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winspool.drv",
        }],
    },
    Entry {
        name: "ext-ms-win-printer-winspool-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winspool.drv",
        }],
    },
    Entry {
        name: "ext-ms-win-printer-winspool-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winspool.drv",
        }],
    },
    Entry {
        name: "ext-ms-win-profile-extender-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "userenv.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-profile-load-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-profile-profsvc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "profsvcext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-profile-userenv-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "profext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-provisioning-platform-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "provplatformdesktop.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ras-rasapi32-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rasapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ras-rasdlg-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rasdlg.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ras-rasman-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rasman.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ras-tapi32-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-raschapext-eap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "raschapext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rastlsext-eap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rastlsext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rdr-davhlpr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "davhlpr.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-reinfo-query-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "reinfo.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-remotewipe-platform-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-resourcemanager-crm-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-resourcemanager-crm-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-resourcemanager-gamemode-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-resourcemanager-gamemode-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rmclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-resources-deployment-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "mrmdeploy.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-resources-languageoverlay-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "languageoverlayutil.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ro-typeresolution-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wintypes.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rometadata-dispenser-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rometadata.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rpc-firewallportuse-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rpcrtremote.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rpc-ssl-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "rpcrtremote.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-gdi-devcaps-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-gdi-object-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-gdi-rgn-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-minuser-display-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-minuser-host-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-minuser-input-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-minuser-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-minuser-private-ext-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-controllernavigation-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "inputhost.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-cursor-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-dc-access-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-dialogbox-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-dpi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-dpi-l1-2-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-draw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-gui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-iam-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-inputintercept-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-integration-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-keyboard-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-message-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-message-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-mininit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-misc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-mouse-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-powermanagement-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-private-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-rawinput-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-synch-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-syscolors-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-sysparams-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-usersecurity-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-window-ansi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-window-ext-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-window-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-winevent-ext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-winstamin-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-wmpointer-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "user32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-rtcore-ntuser-wmpointermin-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-samsrv-accountstore-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "samsrv.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-scesrv-server-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "scesrv.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-search-folder-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "searchfolder.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-secur32-translatename-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "secur32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-appinfoext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "appinfoext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-authbrokerui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "authbrokerui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-authz-helper-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "authentication.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-capauthz-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "capauthz.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-catalog-database-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cryptcatsvc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-certpoleng-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "certpoleng.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-cfl-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cflapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-chambers-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-security-credui-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wincredui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-credui-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "credui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-crosscontainerauthhelper-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-security-cryptui-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "cryptui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-developerunlock-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-security-deviceid-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-security-efs-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "efsext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-efswrt-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "efswrt.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-kerberos-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "kerberos.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-ngc-local-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ngclocal.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-shutdownext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shutdownext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-slc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "slc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-srp-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "srpapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-tokenbrokerui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "tokenbrokerui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-vaultcds-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "vaultcds.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-vaultcds-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "vaultcds.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-vaultcli-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "vaultcli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-security-winscard-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winscard.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-sensors-core-private-l1-1-5",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sensorsnativeapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-sensors-utilities-private-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sensorsutilsv2.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-servicing-uapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "servicinguapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-candidateaccountmgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "usermgrcli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-userinit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "userinitext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-usermgr-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "usermgrcli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-usermgr-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "usermgrcli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-usertoken-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wtsapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-wininit-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wininitext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-winlogon-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winlogonext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-winsta-l1-1-4",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winsta.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-session-wtsapi32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wtsapi32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-setupapi-classinstallers-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "setupapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-setupapi-inf-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "setupapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-setupapi-logging-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "setupapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-aclui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "aclui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-browsersettingsync-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-comctl32-da-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "comctl32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-comctl32-init-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "comctl32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-comctl32-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "comctl32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-comctl32-window-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "comctl32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-comdlg32-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "comdlg32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-directory-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-efsadu-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "efsadu.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-embeddedmode-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "embeddedmodesvcapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-exports-internal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shell32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-fileplaceholder-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.fileexplorer.common.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-knownfolderext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-ntshrui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ntshrui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-propsys-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "propsys.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-shdocvw-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shdocvw.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-shell32-l1-2-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shell32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-shell32-l1-3-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shell32.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-shlwapi-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shlwapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell-shlwapi-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "shlwapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell32-shellcom-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell32-shellfolders-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-shell32-shellfolders-l1-2-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-smbshare-browser-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "browser.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-smbshare-browserclient-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "browcli.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-smbshare-sscore-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sscoreext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-spinf-inf-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "spinf.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-storage-hbaapi-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "hbaapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-storage-iscsidsc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "iscsidsc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-storage-sense-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "storageusage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-storage-sense-l1-2-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "storageusage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-sxs-oleautomation-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sxs.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-teapext-eap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "eapteapext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-test-sys1-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-test-sys2-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-tsf-inputsetting-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "input.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-tsf-msctf-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "msctf.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ttlsext-eap-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "ttlsext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-ui-viewmanagement-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-uiacore-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "uiautomationcore.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-umpoext-umpo-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "umpoext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-usp10-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "gdi32full.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-uwf-servicing-apis-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "uwfservicingapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-uxtheme-themes-l1-1-2",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "uxtheme.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-virtualizationcontext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "daxexec.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wer-reporting-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wer.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wer-ui-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "werui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wer-wct-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wer.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wer-xbox-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-wevtapi-eventlog-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wevtapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-winlogon-mincreds-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-winrt-device-access-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "deviceaccess.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-winrt-storage-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-winrt-storage-l1-2-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.storage.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wlan-grouppolicy-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wlgpclnt.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wlan-onexui-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "onexui.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wlan-scard-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "winscard.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wpc-webfilter-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wpcwebfilter.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wpn-phoneext-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-wrp-sfc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "sfc.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wsclient-devlicense-l1-1-1",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wsclient.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wwaext-misc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wwaext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wwaext-module-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wwaext.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-wwan-wwapi-l1-1-3",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "wwapi.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-xaml-controls-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "windows.ui.xaml.phone.dll",
        }],
    },
    Entry {
        name: "ext-ms-win-xaml-pal-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-xaudio-platform-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-xblauth-console-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win-xboxlive-xboxnetapisvc-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-win32-subsystem-query-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
    Entry {
        name: "ext-ms-windowscore-deviceinfo-l1-1-0",
        sealed: true,
        hosts: &[Host {
            alias: "",
            target: "",
        }],
    },
];
