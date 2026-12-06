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
