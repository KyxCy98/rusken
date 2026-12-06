use super::Check;
use crate::report::{Level, Report};
use crate::uname;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::collections::HashMap;

pub struct KernelCheck;

impl Check for KernelCheck {
	fn name(&self) -> &'static str {
		"kernel"
	}
	fn run(&self, r: &mut Report) {
		run(r);
	}
}

pub fn run(r: &mut Report) {
	let Some(state) = gather_state(r) else {
		return
	};
	r.add(
		Level::Info,
		"Kernel",
		"release",
		state.release.clone()
	);
	r.add(
		Level::Info,
		"Kernel",
		"version",
		state.version.clone()
	);
	r.add(
		Level::Info,
		"Kernel",
		"machine",
		state.machine.clone()
	);
	if let Some(p) = state.config_src.as_ref() {
		r.add(
			Level::Info,
			"Kernel",
			"config",
			format!("loaded from {}", p.display())
		);
	} else {
		r.add(
			Level::Info,
			"Kernel",
			"config",
			"no /boot/config-* or /proc/config.gz. CVE Validation degraded"
		);
	}
	
	check_version(r, &state);
	check_cmdline(r, &state);
	check_secure_boot(r);
	check_dkms(r);
	check_modules(r, &state);
	check_initramfs(r, &state.release);
	check_grub(r, &state.release);
	check_dmesg(r);
	check_tainted(r, &state);
	check_hardware(r);
	
	check_attack_surface(r, &state);
	check_cpu_mitigations(r);
	check_kernel_mitigations(r, &state);

	check_backport_status(r, &state);
	check_cve(r, &state);
	
	check_selftests(r);
}



//              KERNEL STATION
//
//
//  Don't touch what you don't understand.
//
//  If it breaks, it was probably your fault.
//  If it works, I have no idea why.
//
//  Tested on my machine.
//  Blessed by the compiler.
//
//  This code knows things.
//
//  Thanks for using this tool.
//

#[derive(Debug, Clone, Copy, PartialEq)
pub enum Distro {
	Ubuntu,
	Debian,
	Other
}

pub struct KernelState {
	release: String,
	version: String,
	machine: String,
	parshed: Option<(u32, u32, u32)>,
	distro: Distro,
	config: Option<HashMap<String, String>>,
	cnofig_src: Option<PathBuf>,
	cmdline: String,
	userns: Option<bool>,
	lockdown: Option<String>,
	loaded_modules: Option<Vec<String>>,
}

fn gahter_state(r: &mut Report) -> Option<KernelState> {
	let u = match uname::uname() {
		Ok(u) => u,
		Err(e) => {
			r.add(
				Level::Fail,
				"Kernel",
				"uname",
				format!("syscall failed:; {e}")
			);
			return None;
		}
	};

	let release = uname::to_str(&u.release).to_string();
	let version = uname::to_str(&u.version).to_string();
	let machine = uname::to_str(&u.machine).to_string();
	let parsed = parse_kver(&release);
	let distro = detect_distro();

	let (config, config_src) = match load_config(&release) {
		Some((m, p)) => (Some(m), Some(p)),
		None => (None, None),
	};
	
	let cmdline = fs.read_to_string("/proc/cmdline")
		.unwrap_or_default()
		.trim()
		.to_string();
		
	let userns = unprivileged_userns_enabled();
	let lockdown = fs::read_to_string("/sys/kernel/security/lockdown")
		.ok()
		.map(|s| s.trim().to_string());
		
	let loaded_modules = fs::read_to_string("/proc/modules").ok().map(|t| {
		t.lines()
			.filter_map(|1| {
				1.split_whitespace()
					.next()
					.map(|s| s.replace('_', "-"))
			})
			.collect()
	});

	Some(KernelState {
		release,
		version,
		machine,
		parsed,
		distro,
		config,
		config_src,
		cmdline,
		userns,
		lockdown,
		loaded_modules,
	})
}

fn detect_distro() -> Distro {
    if let Ok(text) = fs::read_to_string("/etc/os-release") {
        let mut is_ubuntu = false;
        let mut is_debian = false;
        for line in text.lines() {
            if line.starts_with("ID=") {
                let id = line.trim_start_matches("ID=").trim_matches('"');
                match id {
                    "ubuntu" => is_ubuntu = true,
                    "debian" => is_debian = true,
                    _ => {}
                }
            }
            if line.starts_with("ID_LIKE=") {
                let likes = line.trim_start_matches("ID_LIKE=").trim_matches('"');
                if likes.contains("ubuntu") {
                	is_ubuntu = true;
                }
                if likes.contains("debian") && !is_ubuntu {
                	is_debian = true;
                }
            }
        }
        if is_ubuntu {
        	return Distro::Ubuntu;
        }
        if is_debian { 
        	return Distro::Debian;
        }
    }
    if Path::new("/etc/debian_version").exists() {
    	if let Ok(lsb) = fs::read_to_string("/etc/lsb-release") {
    		if lsb.contains("Ubuntu") {
    			return Distro::Ubuntu;
    		}
    		return Distro::Debian;
    	}
    	Distro::Other
    }
}

fn check_version(r: %mut Report, state: &KernelState) {
	let Some((maj, min, _)) = state.parsed else {
		r.add(
			Level::Warn,
			"Kernel",
			"kernel age",
			format!("cannot parse release '{}'", state.release)
		);
		return;
	};

	let is_its = matches!((maj, min),
		(4, 19) | (5, 4) | (5, 10) | (5, 15) |
		(6, 1) | (6, 6,)| (6, 12) | (6, 13));

	if maj < 5 {
		r.add(
			Level::Warn,
			"Kernel",
			"kernel age",
			format!("outdated kernel series detected (major {maj}). consider upgrading to a supported release")
		);
	} else if is_lts {
		r.add(
			Level::Ok,
			"Kernel",
			"kernel age",
			format!("LTS {maj}.{min} Kernel release detected")
		);
	} else {
		r.add(
			Level::Ok,
			"Kernel",
			"kernel age",
			format!("kernel release {}.{}. no version age warning triggered", naj, min);
		);
	}

	match state.distro {
		Distro::Ubuntu => {
			if let Some(abi) = ubuntu_abi(&state.release) {
				r.add(
					Level::Info,
					"Kernel",
					"ubuntu ABI",
					format!("Ubuntu kernel ABI identified: {abi}")
				)
			}
		}
		Distro::Debian => {
			if let Some(pkg) = debian_base_version(&state_version) {
				r.add(
					Level::Info,
					"Kernel",
					"debian source",
					format!("Debian kernel package base identified: {pkg}")
				);
			}
		}
		Distro::Other => {}
	}
}

fn check_cmdline(r: &mut Report, state: &KernelState) {
    if state.cmdline.is_empty() {
    	return;
    }

    let tokens: Vec<&str> = state.cmdline.split_whitespace().collect();

    let banned: &[(&str, Level, &str)] = &[
        ("mitigations=off", Level::Fail,
         "CPU security mitigations explicitly disabled via kernel cmdline"),
        ("nopti", Level::Fail, "PTI mitigation disabled via kernel cmdline"),
        ("nosmap", Level::Fail, "SMAP protection disabled via kernel cmdline"),
        ("nosmep", Level::Fail, "SMEP protection disabled via kernel cmdline"),
        ("nokaslr", Level::Warn, "KASLR explicitly disabled via kernel cmdline"),
        ("slub_debug=FZPU", Level::Warn,
         "SLUB debugging configuration may affect heap hardening"),
        ("page_poison=0", Level::Warn, "page poisoning explicitly disabled"),
        ("init_on_alloc=0", Level::Warn, "memory initialization on allocation explicitly disabled"),
    ];
    for (tok, lvl, msg) in banned {
        if tokens.contains(tok) {
           r.add(*lvl, "Kernel", "cmdline", *msg);
        }
    }
    
    if !tokens.iter().any(|t| t.starts_with("nokaslr")) {
       r.add(
       		Level::Ok,
       		"Kernel",
       		"cmdline",
       		"KASLR not explicitly disabled via kernel cmdline"
       	);
    }
    
    if tokens.iter().any(|t| t.starts_with("iommu=")
        || *t == "intel_iommu=on"
        || *t == "amd_iommu=on")
    {
        r.add(
             Level::Ok,
             "Kernel",
             "cmdline",
             "IOMMU activation requested via kernel cmdline"
        );
    } else {
        r.add(
        	 Level::Info,
        	 "Kernel",
        	 "cmdline",
             "IOMMU activation not requested via kernel cmdline"
        );
    }
 }

 fn check_secure_boot(r: &mut Report) {
     let dir = Path::new("/sys/firmware/efi/efivars");
     if !dir.is_dir() {
         r.add(
         	  Level::Info,
         	  "Kernel",
         	  "secure boot",
         	  "EFI firmware environment not detected"
         );
         return;
     }
     let mut enabled = None;
     if let Ok(entries) = fs::read_dir(dir) {
         for e in entries.flatten() {
             let n = e.file_name();
             let n = n.to_string_lossy();
             if n.starts_with("SecureBoot-") {
                 if let Ok(buf) = fs::read(e.path()) {
                     if buf.len() >= 5 {
                     	enabled = Some(buf[4] == 1);
                     }
                 }
             }
         }
     }
     match enabled {
         Some(true) => r.add(
         	Level::Ok,"Kernel",
         	"secure boot",
         	"is enabled"
         ),
         Some(false) => r.add(
         	Level::Warn, 
         	"Kernel", 
         	"secure boot", 
         	"is disabled"
         ),
         None => r.add(
         	Level::Info,
         	"Kernel", 
         	"secure boot",
         	"Secure Boot state could not be determined"
         ),
     }
 }

 fn check_dkms(r: &mut Report) {
 	let base = Path::new("/var/lib/dkms");
 	if !base.is_dir() {
 		r.add(
 			Level::Info,
 			"Kernel",
 			"dkms",
 			"DKMS framework is not installed"
 		)
 		return;
 	}
 	let cur = uname::uname().ok().map(|u| uname::to_str(&u.release).to_string());
 	let OK(mods) = fs::read_dir(base) else {
 		return;
 	};
	for m in mods.flatten() {
        let mname = m.file_name().to_string_lossy().into_owned();
        let Ok(vers) = fs::read_dir(m.path()) else {
        	continue;
        };
        for v in vers.flatten() {
            let vname = v.file_name().to_string_lossy().into_owned();
            let built = cur.as_deref().map(|cur| {
                fs::read_dir(v.path()).ok().into_iter().flatten().flatten()
                    .any(|k| k.file_name().to_string_lossy() == cur)
            }).unwrap_or(false);
            let (lvl, tag) = if built {
                (
                	Level::Ok,
                	"module {mname} ({vname}) built for current kernel"
                )
            } else {
                (
                	Level::Warn,
                	"module {mname} ({vname}) has no build detected for current kernel"
                )
            };
            r.add(
            	lvl,
            	"Kernel",
            	"dkms",
            	format!("{mname} {vname} {tag}")
            );
        }
     }
 }

 fn check_modules(r: &mut Report, state: &KernelState) {
     match state.loaded_modules.as_ref() {
         Some(mods) => {
             r.add(
             	Level::Info,
             	"Kernel",
             	"modules",
             	format!("{} loaded", mods.len())
             );
             let danger = [
             	"algif-aead",
             	"af-alg",
             	"nf-tables",
             	"io-uring",
             	"esp4",
             	"esp6",
             	"ksmbd"
             ];
             for m in danger {
                 if mods.iter().any(|x| x == m) {
                     r.add(
                     	Level::Info,
                     	"Kernel",
                     	"module_loaded",
                     	m
                     );
                 }
             }
         }
         None => r.add(
         	Level::Info,
         	"Kernel",
         	"modules",
         	"unable to read loaded kernel modules"
         ),
     }
 }

 fn check_initramfs(r: &mut Report, release: &str) {
     let c = [
         format!("/boot/initramfs-{release}.img"),
         format!("/boot/initrd.img-{release}"),
         format!("/boot/initrd-{release}"),
     ];
     match c.iter().find(|p| Path::new(p).is_file()) {
         Some(p) => r.add(
         	Level::Ok,
         	"Kernel",
         	"initramfs",
            format!("initramfs image found: {p}")
         ),
         None => r.add(
         	Level::Fail,
         	"Kernel",
         	"initramfs",
            format!("no initramfs image detected for kernel release {release}")
         ),
     }
 }

 fn check_grub(r: &mut Report, release: &str) {
     for p in ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/etc/grub2.cfg"] {
         if let Ok(text) = fs::read_to_string(p) {
             if text.contains(release) {
                 r.add(
                 	Level::Ok,
                 	"Kernel",
                 	"grub",
                    format!("kernel release {release} referenced in GRUB configuration {p}")
                 );
             } else {
                 r.add(
                 	Level::Warn,
                 	"Kernel",
                 	"grub",
                    format!("kernel release {release} not referenced in GRUB configuration {p}"));
             }
             return;
         }
     }
     r.add(
     	Level::Info,
     	"Kernel",
     	"grub",
     	"GRUB configuration file not found in standard locations");
 }

 fn check_dmesg(r: &mut Report) {
     let Ok(out) = Command::new("dmesg").arg("-T").output() else {
         r.add(
         	Level::Warn,
         	"Kernel",
         	"dmesg",
         	"unable to execute dmesg command"
         );
         return;
     };
     if !out.status.success() {
         r.add(
         	Level::Warn,
         	"Kernel",
         	"dmesg",
            "kernel log access denied. check permissions or dmesg_restrict"
         );
         return;
     }
     let text = String::from_utf8_lossy(&out.stdout);
     let pats = [
         "Kernel panic",
         "Call Trace",
         "BUG:",
         "Oops",
         "general protection fault",
         "WARNING:",
         "UBSAN:",
         "KASAN:",
         "refcount_t: underflow",
         "refcount_t: saturated",
     ];
     let hits: Vec<_> = text.lines()
         .filter(|l| pats.iter().any(|p| l.contains(p)))
         .map(|l| l.trim().to_string())
         .take(5)
         .collect();
     if hits.is_empty() {
         r.add(
         	Level::Ok,
         	"Kernel",
         	"dmesg",
         	"no matching kernel fault or diagnostic patterns detected"
         );
     } else {
         r.add(
         	Level::Fail,
         	"Kernel",
         	"dmesg",
            format!("{} matching diagnostic entries detected: {}", hits.len(), hits.join(" | "))
         );
     }
 }

const TAINT_FLAGS: &[&str] = &[
    "G:proprietary-module",
    "F:forced-module-load",
    "S:smp-unsupported",
    "R:forced-module-unload",
    "M:machine-check",
    "B:bad-page",
    "U:user-requested",
    "D:oops-or-panic",
    "A:acpi-override",
    "W:kernel-warning",
    "C:staging-driver",
    "I:firmware-workaround",
    "O:out-of-tree-module",
    "E:unsigned-module",
    "L:soft-lockup",
    "K:livepatched",
    "X:aux-taint",
    "T:struct-randomization",
    "N:test-module",
];

fn check_tainted(r: &mut Report, _state: &KernelState) {
    let Ok(s) = fs::read_to_string("/proc/sys/kernel/tainted") else {
    	return;
    };
    let Ok(v) = s.trim().parse::<u64>() else {
    	return;
    };
    if v == 0 {
        r.add(
        	Level::Ok,
        	"Kernel",
        	"tainted",
        	"0 (clean)"
        );
        return;
    }
    let decoded: Vec<&str> = TAINT_FLAGS.iter().enumerate()
        .filter(|(i, _)| v & (1u64 << i) != 0)
        .map(|(_, name)| *name)
        .collect();
    let severity = if v & (1 << 7) != 0 {
    	Level::Fail
    } else {
    	Level::Warn
    };
    r.add(
    	severity,
    	"Kernel",
    	"tainted",
        format!("0x{v:x} [{}]", decoded.join(", "))
    );
}

fn check_hardware(r: &mut Report) {
    if let Ok(mi) = fs::read_to_string("/proc/meminfo") {
        let pick = |k: &str| {
            mi.lines().find(|l| l.starts_with(k)).unwrap_or("").trim().to_string()
        };
        r.add(
        	Level::Info,
        	"Kernel",
        	"meminfo",
            format!("{} | {}", pick("MemTotal:"), pick("MemAvailable:"))
        );
    }

    let tz = Path::new("/sys/class/thermal");
    if tz.is_dir() {
        let mut max = 0.0f32;
        let mut hot = Vec::new();
        if let Ok(es) = fs::read_dir(tz) {
            for e in es.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if !n.starts_with("thermal_zone") {
                	continue;
                }
                if let Ok(s) = fs::read_to_string(e.path().join("temp")) {
                    if let Ok(mc) = s.trim().parse::<f32>() {
                        let c = mc / 1000.0;
                        if c > max {
                        	max = c;
                        }
                        if c >= 90.0 {
                        	hot.push(format!("{n}={c:.1}C"));
                        }
                    }
                }
            }
        }
        if hot.is_empty() {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"thermal",
            	format!("max {max:.1}C")
            );
        } else {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"thermal",
                format!("hot zones: {}", hot.join(", "))
            );
        }
    }

    let ps = Path::new("/sys/class/power_supply");
    if ps.is_dir() {
        if let Ok(es) = fs::read_dir(ps) {
            for e in es.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Ok(s) = fs::read_to_string(e.path().join("status")) {
                    r.add(
                    	Level::Info,
                    	"Kernel",
                    	"power",
                        format!("{n}: {}", s.trim())
                    );
                }
            }
        }
    }
}

fn check_attack_surface(r: &mut Report, state: &KernelState) {
    match state.userns {
        Some(true) => r.add(
        	Level::Warn,
        	"Kernel",
        	"userns",
            "unprivileged userns ENABLED — broad LPE surface"
        ),
        Some(false) => r.add(
        	Level::Ok,
        	"Kernel",
        	"userns",
            "unprivileged userns disabled"
        ),
        None => r.add(
        	Level::Info,
        	"Kernel",
        	"userns",
        	"unknown"
        ),
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/unprivileged_bpf_disabled") {
        r.add(if v == "0" {
        	Level::Warn
        } else {
        	Level::Ok 
        },
            "Kernel",
            "bpf",
            format!("unprivileged_bpf_disabled={v}")
        );
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/perf_event_paranoid") {
        if let Ok(n) = v.parse::<i32>() {
            r.add(if n < 2 {
            	Level::Warn
            } else { 
            	Level::Ok
            },
                "Kernel",
                "perf",
                format!("perf_event_paranoid={n}")
            );
        }
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/kptr_restrict") {
        if v == "0" {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"kptr_restrict",
                "0 — kernel pointers exposed (KASLR bypass)"
            );
        }
    }
	if let Some(v) = read_sysctl("/proc/sys/kernel/yama/ptrace_scope") {
        if v == "0" {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"ptrace",
                "yama/ptrace_scope=0 — any process can ptrace");
        }
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/randomize_va_space") {
        if v == "0" {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"aslr",
            	"ASLR disabled"
            );
        } else {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"aslr",
                format!("randomize_va_space={v}")
            );
        }
    }

    if let Some(v) = read_sysctl("/proc/sys/vm/mmap_min_addr") {
        if let Ok(n) = v.parse::<u64>() {
            if n == 0 {
                r.add(
                	Level::Fail,
                	"Kernel",
                	"mmap_min_addr",
                    "=0 — NULL-deref LPEs exploitable"
                );
            }
        }
    }
	if let Some(v) = read_sysctl("/proc/sys/kernel/io_uring_disabled") {
        r.add(if v == "0" {
        	Level::Info
        } else {
        	Level::Ok
        },
            "Kernel",
            "io_uring",
            format!("io_uring_disabled={v}")
        );
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/kexec_load_disabled") {
        if v == "0" {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"kexec",
                "kexec_load_disabled=0 — kexec attack surface open"
            );
        }
    }

    if let Some(v) = read_sysctl("/proc/sys/vm/unprivileged_userfaultfd") {
        if v == "1" {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"userfaultfd",
                "unprivileged userfaultfd enabled"
            );
        }
    }

    let mut fs_ok = 0;
    let mut fs_total = 0;
    for (path, safe) in [
        ("/proc/sys/fs/protected_symlinks", "1"),
        ("/proc/sys/fs/protected_hardlinks", "1"),
        ("/proc/sys/fs/protected_fifos", "2"),
        ("/proc/sys/fs/protected_regular", "2"),
    ] {
        fs_total += 1;
        if let Some(v) = read_sysctl(path) {
            if v == safe {
            	fs_ok += 1;
            }
        }
    }
    if fs_total > 0 {
        r.add(if fs_ok == fs_total {
        	Level::Ok
        } else {
        	Level::Warn
        },
              "Kernel",
              "fs_protected",
              format!("{fs_ok}/{fs_total} symlink/hardlink/fifo guards enabled")
        );
    }
}

fn check_cpu_mitigations(r: &mut Report) {
    let dir = Path::new("/sys/devices/system/cpu/vulnerabilities");
    if !dir.is_dir() {
        r.add(
        	Level::Info,
        	"Kernel",
        	"cpu_mitigations",
            "sysfs entry not present"
        );
        return;
    }
    let Ok(es) = fs::read_dir(dir) else {
    	return;
    };
    for e in es.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if let Ok(s) = fs::read_to_string(e.path()) {
            let s = s.trim();
            let lvl = if s.contains("Vulnerable") {
            	Level::Fail
            } else if s.contains("Unknown") { 
            	Level::Warn
            } else {
            	Level::Ok
            };
            r.add(
            	lvl,
            	"Kernel",
            	"cpu_mitig",
            	format!("{n}: {s}")
            );
        }
    }
}

fn check_kernel_mitigations(r: &mut Report, state: &KernelState) {
    match state.lockdown.as_deref() {
        Some(s) if s.contains("[confidentiality]") =>
            r.add(
            	Level::Ok,
            	"Kernel",
            	"lockdown",
            	"confidentiality — strongest"
            ),
        Some(s) if s.contains("[integrity]") =>
            r.add(
            	Level::Ok,
            	"Kernel",
            	"lockdown",
            	"integrity"
            ),
        Some(s) if s.contains("[none]") =>
            r.add(
            	Level::Info,
            	"Kernel", 
            	"lockdown", 
            	"none"
            ),
        Some(s) => r.add(
        		Level::Info,
        		"Kernel",
        		"lockdown",
        		s
        	),
        None => r.add(
        		Level::Info,
        		"Kernel",
        		"lockdown",
        		"not available"
        	),
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/module_sig_enforce") {
        r.add(if v == "1" {
        	Level::Ok 
        } else {
        	Level::Warn
        },
            "Kernel",
            "module_sig",
            format!("enforced={v}")
        );
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/modules_disabled") {
        if v == "1" {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"modules_disabled",
                "1 (cannot load modules)"
            );
        }
    }

    if let Ok(text) = fs::read_to_string("/proc/kallsyms") {
        let mut sample = None;
        for line in text.lines().take(50) {
            if let Some(addr) = line.split_whitespace().next() {
                if addr.len() > 8 && addr != "0000000000000000" {
                    sample = Some(addr.to_string());
                    break;
                }
            }
        }
        match sample {
            Some(_) => r.add(
            	Level::Info,
            	"Kernel",
            	"kaslr",
                "addresses readable (kptr_restrict permits)"
            ),
            None => r.add(
            	Level::Ok,
            	"Kernel",
            	"kaslr",
                "kallsyms hidden (kptr_restrict=1/2)"
            ),
        }
    }

    if let Some(v) = read_sysctl("/proc/sys/kernel/init_on_alloc") {
        r.add(if v == "1" {
        	Level::Ok
        } else {
        	Level::Info
        },
            "Kernel",
            "init_on_alloc",
            v
        );
    }
}

fn check_backport_status(r: &mut Report, state: &KernelState) {
    match state.distro {
        Distro::Ubuntu => check_ubuntu_backport(r, state),
        Distro::Debian => check_debian_backport(r, state),
        Distro::Other => {
            r.add(
            	Level::Info,
            	"Kernel",
            	"backport",
                "non-Ubuntu/Debian distro — consult vendor security tracker"
            );
        }
    }
}

fn check_ubuntu_backport(r: &mut Report, state: &KernelState) {
    let Some(abi) = ubuntu_abi(&state.release) else {
        r.add(
        	Level::Warn,
        	"Kernel",
        	"ubuntu_abi",
            format!("cannot parse ABI from '{}'", state.release)
        );
        return;
    };

    let flavour = ubuntu_flavour(&state.release);
    if let Some(f) = flavour.as_deref() {
        if f != "generic" && f != "generic-64k" {
            r.add(
            	Level::Info,
            	"Kernel",
            	"ubuntu_abi",
                format!("flavour '{f}' uses derivative ABI sequence (starts at 1000)")
            );
        }
    }

    let pkg_candidates = [
        format!("linux-image-{}", state.release),
        format!("linux-image-{}-generic", state.release),
    ];
    for pkg in &pkg_candidates {
        if let Ok(v) = dpkg_version(pkg) {
            r.add(
            	Level::Info,
            	"Kernel",
            	"ubuntu_package",
                format!("{pkg} = {v}")
            );
            break;
        }
    }

    if Path::new("/var/run/reboot-required").exists() {
        r.add(
        	Level::Warn,
        	"Kernel",
        	"reboot_required",
            "kernel update installed but not yet rebooted — running ABI may be vulnerable"
        );
    }

    if let Ok(es) = fs::read_dir("/boot") {
        let mut newest: Option<String> = None;
        for e in es.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("vmlinuz-") {
                let ver = n.trim_start_matches("vmlinuz-");
                if newest.as_deref().map(|cur| ver > cur).unwrap_or(true) {
                    newest = Some(ver.to_string());
                }
            }
        }
        if let Some(newest) = newest {
            if newest != state.release {
                r.add(
                	Level::Warn,
                	"Kernel",
                	"stale_kernel",
                    format!("running {} but newest in /boot is {} — reboot to apply patches", state.release, newest)
                );
            }
        }
    }

    r.add(
    	Level::Info,
    	"Kernel",
    	"ubuntu_backport",
        format!("running ABI {abi} — verify against https://ubuntu.com/security/cves?q=&package=linux")
    );
}

fn check_debian_backport(r: &mut Report, state: &KernelState) {
    let base = debian_base_version(&state.release);
    if let Some(b) = &base {
        r.add(
        	Level::Info,
        	"Kernel",
        	"debian_source",
        	b
        );
    }

    let pkg = format!("linux-image-{}", state.release);
    if let Ok(v) = dpkg_version(&pkg) {
        r.add(
        	Level::Info,
        	"Kernel",
        	"debian_package",
        	format!("{pkg} = {v}")
        );
    } else {
        if let Ok(out) = Command::new("dpkg-query")
            .args(["-W", "-f=${Package}=${Version}\n", "linux-image-*"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let lines: Vec<&str> = text.lines().take(3).collect();
                if !lines.is_empty() {
                    r.add(
                    	Level::Info,
                    	"Kernel",
                    	"debian_packages",
                        lines.join(" | ")
                    );
                }
            }
        }
    }

    if Path::new("/var/run/reboot-required").exists() {
        r.add(
        	Level::Warn,
        	"Kernel",
        	"reboot_required",
            "kernel update installed but not yet rebooted"
        );
    }

    r.add(
    	Level::Info,
    	"Kernel",
    	"debian_backport",
        "Debian uname release does NOT reflect patched source version — verify against https://security-tracker.debian.org/tracker/"
    );
}

type Gate = fn(&KernelState) -> Option<bool>;

struct Cve {
    id: &'static str,
    desc: &'static str,
    branches: &'static [((u32, u32, u32), (u32, u32, u32))],
    configs: &'static [&'static str],
    required_module: Option<&'static str>,
    gates: &'static [(&'static str, Gate)],
    ubuntu_fixed_abi: Option<u32>,
    debian_fixed_version: Option<(&'static str, u32, u32)>,
}

const CVES: &[Cve] = &[
    // -----------------------------------------------------------------------
    // 2021
    // -----------------------------------------------------------------------
    Cve {
        id: "CVE-2021-4034",
        desc: "PwnKit — pkexec argument injection",
        branches: &[],
        configs: &[],
        required_module: None,
        gates: &[("pkexec+SUID present", |_| Some(pkexec_vulnerable()))],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },

    // -----------------------------------------------------------------------
    // 2022
    // -----------------------------------------------------------------------
    Cve {
        id: "CVE-2022-0847",
        desc: "Dirty Pipe — pipe buffer UAF",
        branches: &[
            ((5, 8, 0), (5, 16, 11)),
            ((5, 15, 0), (5, 15, 25)),
            ((5, 10, 0), (5, 10, 102)),
        ],
        configs: &[],
        required_module: None,
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: Some(29),
        debian_fixed_version: Some(("5.10", 5, 10, 0)),
    },
    Cve {
        id: "CVE-2022-0185",
        desc: "fs_context heap overflow",
        branches: &[
            ((5, 1, 0), (5, 16, 2)),
            ((5, 15, 0), (5, 15, 16)),
            ((5, 10, 0), (5, 10, 93)),
            ((5, 4, 0), (5, 4, 172)),
            ((4, 19, 0), (4, 19, 226)),
        ],
        configs: &["CONFIG_FS_CONTEXT"],
        required_module: None,
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(27),
        debian_fixed_version: None,
    },
    // -----------------------------------------------------------------------
    // 2023
    // -----------------------------------------------------------------------
    Cve {
        id: "CVE-2023-0386",
        desc: "OverlayFS privilege escalation",
        branches: &[((5, 11, 0), (6, 1, 9))],
        configs: &["CONFIG_OVERLAY_FS"],
        required_module: None,
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(30),
        debian_fixed_version: Some(("6.1", 6, 1, 0)),
    },
    Cve {
        id: "CVE-2023-32233",
        desc: "nf_tables UAF (LPE)",
        branches: &[((6, 3, 0), (6, 3, 2))],
        configs: &["CONFIG_NF_TABLES"],
        required_module: Some("nf-tables"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(25),
        debian_fixed_version: None,
    },

    // -----------------------------------------------------------------------
    // 2024
    // -----------------------------------------------------------------------
    Cve {
        id: "CVE-2024-1086",
        desc: "nf_tables double-free (LPE)",
        branches: &[((5, 14, 0), (6, 7, 3))],
        configs: &["CONFIG_NF_TABLES"],
        required_module: Some("nf-tables"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(39),
        debian_fixed_version: Some(("6.1", 6, 1, 76)),
    },
    Cve {
        id: "CVE-2024-0582",
        desc: "io_uring page UAF (LPE)",
        branches: &[((6, 4, 0), (6, 7, 0))],
        configs: &["CONFIG_IO_URING"],
        required_module: Some("io-uring"),
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: Some(33),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2024-26809",
        desc: "nft_set_pipapo double-free (LPE)",
        branches: &[((5, 19, 0), (6, 8, 2))],
        configs: &["CONFIG_NF_TABLES"],
        required_module: Some("nf-tables"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(41),
        debian_fixed_version: Some(("6.1", 6, 1, 83)),
    },
    Cve {
        id: "CVE-2024-36974",
        desc: "taprio OOB write (LPE)",
        branches: &[
            ((5, 5, 0), (5, 10, 222)),
            ((6, 7, 0), (6, 9, 6)),
        ],
        configs: &["CONFIG_NET_SCH_TAPRIO"],
        required_module: Some("sch-taprio"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2024-41010",
        desc: "netfilter nf_tables LPE",
        branches: &[
            ((6, 6, 0), (6, 9, 10)),
            ((6, 7, 0), (6, 9, 10)),
        ],
        configs: &["CONFIG_NF_TABLES"],
        required_module: Some("nf-tables"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: Some(("6.1", 6, 1, 176)),
    },
    // -----------------------------------------------------------------------
    // 2025
    // -----------------------------------------------------------------------
    Cve {
        id: "CVE-2025-21756",
        desc: "vsock UAF — transport reassignment",
        branches: &[
            ((5, 15, 0), (5, 15, 200)),
            ((6, 1, 0), (6, 1, 170)),
            ((6, 6, 0), (6, 6, 100)),
            ((6, 12, 0), (6, 12, 20)),
        ],
        configs: &["CONFIG_VSOCKETS"],
        required_module: Some("vsock"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: Some(("6.1", 6, 1, 170)),
    },
    Cve {
        id: "CVE-2025-37947",
        desc: "ksmbd streams_xattr OOB write (LPE)",
        branches: &[((6, 13, 0), (6, 14, 7))],
        configs: &["CONFIG_SMB_SERVER"],
        required_module: Some("ksmbd"),
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-38502",
        desc: "BPF cgroup local storage OOB (LPE)",
        branches: &[
            ((5, 9, 0), (5, 15, 192)),
            ((5, 16, 0), (6, 1, 151)),
            ((6, 2, 0), (6, 6, 105)),
            ((6, 7, 0), (6, 12, 46)),
            ((6, 13, 0), (6, 16, 1)),
        ],
        configs: &["CONFIG_BPF_SYSCALL"],
        required_module: None,
        gates: &[("unprivileged BPF", |s| unprivileged_bpf(s))],
        ubuntu_fixed_abi: None,
        debian_fixed_version: Some(("6.1", 6, 1, 176)),
    },
    Cve {
        id: "CVE-2025-38352",
        desc: "POSIX CPU timers TOCTOU (LPE)",
        branches: &[
            ((2, 6, 36), (5, 4, 295)),
            ((5, 5, 0), (5, 10, 239)),
            ((5, 11, 0), (5, 15, 186)),
            ((6, 2, 0), (6, 6, 94)),
            ((6, 15, 0), (6, 15, 3)),
        ],
        configs: &["CONFIG_POSIX_TIMERS"],
        required_module: None,
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-21836",
        desc: "io_uring/kbuf buffer-list reuse UAF (LPE)",
        branches: &[((5, 19, 0), (6, 13, 4))],
        configs: &["CONFIG_IO_URING"],
        required_module: Some("io-uring"),
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-13350",
        desc: "AF_UNIX UAF — Ubuntu legacy GC stack",
        branches: &[], // Ubuntu-specific; handled entirely via gate
        configs: &["CONFIG_UNIX"],
        required_module: None,
        gates: &[("Ubuntu 6.8.0-56.58..-84.84", |s| {
            Some(is_ubuntu_af_unix_vulnerable(s))
        })],
        ubuntu_fixed_abi: Some(84),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-21702",
        desc: "sch_htb/qdisc OOB (LPE)",
        branches: &[((4, 0, 0), (6, 6, 999))],
        configs: &["CONFIG_NET_SCH_HTB", "CONFIG_NET_SCH_HFSC"],
        required_module: Some("sch-htb"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-21692",
        desc: "ets qdisc OOB indexing (LPE)",
        branches: &[((4, 0, 0), (6, 6, 999))],
        configs: &["CONFIG_NET_SCH_ETS"],
        required_module: Some("sch-ets"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-37749",
        desc: "ppp_sync_txmung OOB read (LPE)",
        branches: &[((4, 0, 0), (6, 15, 0))],
        configs: &["CONFIG_PPP"],
        required_module: Some("ppp-generic"),
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2025-38204",
        desc: "Linux kernel privilege escalation (2025)",
        branches: &[((5, 4, 0), (6, 15, 0))],
        configs: &[],
        required_module: None,
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
    // -----------------------------------------------------------------------
    // 2026 — actively exploited / high-impact
    // -----------------------------------------------------------------------
    Cve {
        id: "CVE-2026-31431",
        desc: "Copy Fail — algif_aead AF_ALG LPE",
        branches: &[((4, 14, 0), (6, 14, 0))],
        configs: &["CONFIG_CRYPTO_USER_API_AEAD"],
        required_module: Some("algif-aead"),
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: Some(60),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2026-43284",
        desc: "Dirty Frag pt.1 — XFRM page-cache write",
        branches: &[((4, 14, 0), (6, 15, 0))],
        configs: &["CONFIG_XFRM", "CONFIG_INET_ESP"],
        required_module: Some("esp4"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(61),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2026-43500",
        desc: "Dirty Frag pt.2 — chained with 43284",
        branches: &[((4, 14, 0), (6, 15, 0))],
        configs: &["CONFIG_XFRM"],
        required_module: Some("esp4"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(61),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2026-46300",
        desc: "Fragnesia — XFRM ESP-in-TCP LPE",
        branches: &[((4, 14, 0), (6, 16, 0))],
        configs: &["CONFIG_XFRM", "CONFIG_INET_ESP"],
        required_module: Some("esp4"),
        gates: &[("none-required", |_| Some(true))],
        ubuntu_fixed_abi: Some(62),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2026-43503",
        desc: "DirtyClone — page-cache write LPE",
        branches: &[
            ((3, 9, 0), (5, 10, 257)),
            ((5, 11, 0), (5, 15, 208)),
        ],
        configs: &["CONFIG_XFRM"],
        required_module: Some("esp4"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: Some(181),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2026-46333",
        desc: "ptrace get_dumpable() LPE + credential disclosure",
        branches: &[((4, 10, 0), (6, 16, 0))],
        configs: &["CONFIG_CHECKPOINT_RESTORE"],
        required_module: None,
        gates: &[("yama ptrace_scope <= 1", |s| yama_ptrace_scope_le1(s))],
        ubuntu_fixed_abi: Some(63),
        debian_fixed_version: None,
    },
    Cve {
        id: "CVE-2026-23111",
        desc: "nf_tables inverted element activity check (LPE)",
        branches: &[((6, 0, 0), (6, 999, 999))],
        configs: &["CONFIG_NF_TABLES"],
        required_module: Some("nf-tables"),
        gates: &[("unprivileged userns", |s| s.userns)],
        ubuntu_fixed_abi: None,
        debian_fixed_version: None,
    },
];

fn check_cve(r: &mut Report, state: &KernelState) {
    let Some(v) = state.parsed else {
        r.add(
        	Level::Warn,
        	"Kernel",
        	"cve",
            "cannot parse version, skipping"
        );
        return;
    };

    let mut confirmed = 0usize;
    let mut uncertain = 0usize;

    for cve in CVES {
        // ----- Gate 1: version -----
        let version_match = if cve.branches.is_empty() {
            true
        } else {
            cve.branches.iter().any(|((a, b, c), (x, y, z))| {
                v >= (*a, *b, *c) && v < (*x, *y, *z)
            })
        };
        if !version_match { continue; }

        // ----- Gate 2: distro backport -----
        if distro_backport_closed(state, cve) {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"cve",
                format!("{} {} — distro patch confirmed (ABI/package)", cve.id, cve.desc)
            );
            continue;
        }

        // ----- Gate 3: config -----
        let mut cfg_closed: Vec<&str> = Vec::new();
        let mut cfg_unknown: Vec<&str> = Vec::new();
        for cfg in cve.configs {
            match config_enabled(state, cfg) {
                Some(true) => {}
                Some(false) => cfg_closed.push(cfg),
                None => cfg_unknown.push(cfg),
            }
        }
        if !cfg_closed.is_empty() {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"cve",
                format!("{} {} — version match but code not compiled ({})", cve.id, cve.desc, cfg_closed.join(","))
            );
            continue;
        }

        // ----- Gate 4a: module loaded -----
        let mut module_missing: Vec<&str> = Vec::new();
        let mut module_unknown = false;
        if let Some(req) = cve.required_module {
            match module_loaded(state, req) {
                Some(false) => module_missing.push(req),
                None => module_unknown = true,
                Some(true) => {}
            }
        }
        if !module_missing.is_empty() {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"cve",
                format!("{} {} — version match but required module not loaded ({})", cve.id, cve.desc, module_missing.join(","))
            );
            continue;
        }

        // ----- Gate 4b: runtime reachability -----
        let mut reach_closed: Vec<&str> = Vec::new();
        let mut reach_unknown: Vec<&str> = Vec::new();
        for (desc, gate) in cve.gates {
            match gate(state) {
                Some(true) => {}
                Some(false) => reach_closed.push(desc),
                None => reach_unknown.push(desc),
            }
        }
        if !reach_closed.is_empty() {
            r.add(
            	Level::Ok,
            	"Kernel",
            	"cve",
                format!("{} {} — runtime gate closed ({})", cve.id, cve.desc, reach_closed.join(","))
            );
            continue;
        }

        // ----- Verdict -----
        let mut unknown: Vec<&str> = cfg_unknown.into_iter()
            .chain(reach_unknown)
            .collect();
        if module_unknown {
            unknown.push("module state unknown");
        }

        if unknown.is_empty() {
            r.add(
            	Level::Fail,
            	"Kernel",
            	"cve",
                format!("{} {} — CONFIRMED vulnerable on {}", cve.id, cve.desc, fmtv(v))
            );
            confirmed += 1;
        } else {
            r.add(
            	Level::Warn,
            	"Kernel",
            	"cve",
                format!("{} {} — version match, cannot verify ({})", cve.id, cve.desc, unknown.join(","))
            );
            uncertain += 1;
        }
    }

    if confirmed == 0 && uncertain == 0 {
        r.add(
        	Level::Ok,
        	"Kernel",
        	"cve",
            "no confirmed match in local CVE table"
        );
    }
    r.add(
    	Level::Info,
    	"Kernel",
    	"cve",
        "local table is illustrative — cross-check distro CVE tracker / NVD"
    );
}

fn distro_backport_closed(state: &KernelState, cve: &Cve) -> bool {
    match state.distro {
        Distro::Ubuntu => {
            if let (Some(fixed), Some(abi)) =
                (cve.ubuntu_fixed_abi, ubuntu_abi(&state.release))
            {
                let flavour = ubuntu_flavour(&state.release);
                let is_main = matches!(flavour.as_deref(),
                    Some("generic") | Some("generic-64k") | None);
                return is_main && abi >= fixed;
            }
            false
        }
        Distro::Debian => {
            if let (Some((series, up, rev)), Some((cur_up, cur_rev))) =
                (cve.debian_fixed_version, debian_pkg_tuple(&state.release))
            {
                if series_matches(series, &state.release) {
                    return (cur_up, cur_rev) >= (up, rev);
                }
            }
            false
        }
        Distro::Other => false,
    }
}

fn check_selftests(r: &mut Report) {
    for p in ["/usr/lib/kselftest", "/usr/libexec/kselftest",
              "/usr/lib/linux-tools/kselftest"] {
        if Path::new(p).is_dir() {
            r.add(
            	Level::Info,
            	"Kernel",
            	"selftests",
                format!("present at {p}")
            );
            return;
        }
    }
    r.add(
    	Level::Info,
    	"Kernel",
    	"selftests",
        "not installed (dev-only; use in-tree ./tools/testing/selftests/run_kselftest.sh and ./tools/testing/kunit/kunit.py run)"
    );
}

fn parse_kver(s: &str) -> Option<(u32, u32, u32)> {
    let base = s.split('-').next()?;
    let mut it = base.split('.').map(|x| x.parse::<u32>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

fn fmtv(v: (u32, u32, u32)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

fn load_config(release: &str) -> Option<(HashMap<String, String>, PathBuf)> {
    let boot = PathBuf::from(format!("/boot/config-{release}"));
    if let Ok(text) = fs::read_to_string(&boot) {
        return Some((parse_config(&text), boot));
    }
    if Path::new("/proc/config.gz").exists() {
        for (cmd, args) in [
            ("zcat", vec!["/proc/config.gz"]),
            ("gzip", vec!["-dc", "/proc/config.gz"]),
        ] {
            if let Ok(out) = Command::new(cmd).args(&args).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    return Some((parse_config(&text),
                                 PathBuf::from("/proc/config.gz")));
                }
            }
        }
    }
    let modcfg = PathBuf::from(format!("/usr/lib/modules/{release}/config"));
    if let Ok(text) = fs::read_to_string(&modcfg) {
        return Some((parse_config(&text), modcfg));
    }
    None
}

fn parse_config(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') { return None; }
            let (k, v) = l.split_once('=')?;
            Some((k.to_string(), v.trim_matches('"').to_string()))
        })
        .collect()
}

fn config_enabled(state: &KernelState, key: &str) -> Option<bool> {
    state.config.as_ref().map(|c| {
        matches!(c.get(key).map(|s| s.as_str()), Some("y") | Some("m"))
    })
}

fn read_sysctl(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn module_loaded(state: &KernelState, name: &str) -> Option<bool> {
    state.loaded_modules.as_ref()
        .map(|mods| mods.iter().any(|m| m == name))
}

fn unprivileged_userns_enabled() -> Option<bool> {
    if let Some(v) = read_sysctl(
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    {
        if v == "1" { return Some(false); }
    }
    if let Some(v) = read_sysctl(
        "/proc/sys/kernel/unprivileged_userns_clone")
    {
        return Some(v == "1");
    }
    if let Some(v) = read_sysctl("/proc/sys/user/max_user_namespaces") {
        return Some(v.parse::<u64>().map(|n| n > 0).unwrap_or(false));
    }
    None
}

fn unprivileged_bpf(state: &KernelState) -> Option<bool> {
    read_sysctl("/proc/sys/kernel/unprivileged_bpf_disabled")
        .map(|v| v == "0")
        .or_else(|| {
            config_enabled(state, "CONFIG_BPF_UNPRIV_DEFAULT_OFF")
                .map(|off| !off)
        })
}

fn yama_ptrace_scope_le1(state: &KernelState) -> Option<bool> {
    match read_sysctl("/proc/sys/kernel/yama/ptrace_scope") {
        Some(v) => v.parse::<u32>().ok().map(|n| n <= 1),
        None => match config_enabled(state, "CONFIG_SECURITY_YAMA") {
            Some(false) => Some(true),
            _ => None,
        },
    }
}

fn is_ubuntu_af_unix_vulnerable(state: &KernelState) -> bool {
    if state.distro != Distro::Ubuntu { return false; }
    // Ubuntu 6.8.0-56.58 through 6.8.0-84.84 (exclusive of fix)
    let Some(abi) = ubuntu_abi(&state.release) else { return false; };
    let flavour = ubuntu_flavour(&state.release);
    if !matches!(flavour.as_deref(), Some("generic") | Some("generic-64k")) {
        return false;
    }
    abi >= 56 && abi < 84
}

fn pkexec_vulnerable() -> bool {
    let p = "/usr/bin/pkexec";
    if !Path::new(p).exists() { return false; }
    if let Ok(meta) = fs::metadata(p) {
        use std::os::unix::fs::PermissionsExt;
        return meta.permissions().mode() & 0o4000 != 0;
    }
    false
}

// ----- Ubuntu ABI / flavour -----

fn ubuntu_abi(release: &str) -> Option<u32> {
    let core = release.split('-').nth(1)?;
    core.parse::<u32>().ok()
}

fn ubuntu_flavour(release: &str) -> Option<String> {
    release.split('-').nth(2).map(|s| s.to_string())
}

// ----- Debian package version -----

fn dpkg_version(pkg: &str) -> Result<String, ()> {
    let out = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", pkg])
        .output()
        .map_err(|_| ())?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() { Err(()) } else { Ok(s) }
    } else {
        Err(())
    }
}

fn debian_base_version(release: &str) -> Option<String> {
    let (maj, min, _) = parse_kver(release)?;
    Some(format!("{maj}.{min}"))
}

fn debian_pkg_tuple(release: &str) -> Option<((u32, u32, u32), u32)> {
    let pkg = format!("linux-image-{}", release);
    let ver = dpkg_version(&pkg).ok()?;
    let (upstream, deb_rev) = ver.split_once('-')?;
    let mut it = upstream.split('.');
    let maj = it.next()?.parse::<u32>().ok()?;
    let min = it.next()?.parse::<u32>().ok()?;
    let patch = it.next().unwrap_or("0").parse::<u32>().unwrap_or(0);
    let rev = deb_rev.split('.').next()?.parse::<u32>().ok()?;
    Some(((maj, min, patch), rev))
}

fn series_matches(series: &str, release: &str) -> bool {
    release.starts_with(series)
}
