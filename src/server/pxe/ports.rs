//! Port déjà pris : quel programme ou quel **service Windows** le tient (affiché dans
//! l'onglet PXE avec un bouton pour l'arrêter : partage de connexion Internet, Hyper-V,
//! VMware, serveur DHCP/TFTP, autre serveur PXE…).
//!
//! Windows : tables des ports de l'API IP Helper (numéro du processus), liste des
//! processus et des services actifs (programme, services qu'il héberge, nom affiché),
//! sans lancer `netstat`, `tasklist` ni `sc`. Arrêter un service ou fermer un programme
//! demande les droits administrateur (voir `admin_task`). Ailleurs : non disponible (les
//! noms demandent les droits administrateur).
// Hors Windows, seules les fonctions pures servent (tests).
#![cfg_attr(not(windows), allow(dead_code))]

/// Protocole d'un port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Udp => "UDP",
            Proto::Tcp => "TCP",
        }
    }
}

/// Service Windows hébergé par un processus : nom court (`SharedAccess`) et nom affiché
/// (« Partage de connexion Internet (ICS) »).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub display: String,
}

/// Processus qui tient un port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub pid: u32,
    pub exe: String,
    pub services: Vec<Service>,
}

impl Owner {
    /// « Partage de connexion Internet (SharedAccess) » ; sans service : « vmnat.exe (PID 12) ».
    pub fn label(&self) -> String {
        if self.services.is_empty() {
            format!("{} (PID {})", self.exe, self.pid)
        } else {
            self.services.iter().map(|s| if s.display.is_empty() || s.display == s.name { s.name.clone() } else { format!("{} ({})", s.display, s.name) }).collect::<Vec<_>>().join(", ")
        }
    }
}

/// Nom de service acceptable (lettres, chiffres, `_ - . $`) : rien d'autre ne passe à
/// l'instance administrateur.
pub fn valid_service_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
}

/// Processus qu'on accepte de fermer : ni le système (0, 4), ni ce programme.
pub fn killable(pid: u32) -> bool {
    pid != 0 && pid != 4 && pid != std::process::id()
}

/// Programme(s) qui tiennent le port UDP `port`, en texte (`None` si inconnu).
pub fn owner(port: u16) -> Option<String> {
    owner_text(Proto::Udp, port)
}

/// Programme(s) ou service(s) qui tiennent `port`, en texte (`None` si inconnu).
pub fn owner_text(proto: Proto, port: u16) -> Option<String> {
    let names: Vec<String> = owners(proto, port).iter().map(Owner::label).collect();
    (!names.is_empty()).then(|| names.join(", "))
}

/// Lectures et actions par l'API Windows.
#[cfg(windows)]
mod native {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SERVICE_NOT_ACTIVE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_CONTROL_STOP,
        SERVICE_STATUS, SERVICE_STOP, SERVICE_WIN32,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    /// Table de ports (appel en deux temps : taille puis lecture). Le tampon est en `u32`
    /// pour l'alignement des structures.
    fn table(read: impl Fn(*mut core::ffi::c_void, &mut u32) -> u32) -> Vec<u32> {
        let mut size = 0u32;
        let _ = read(std::ptr::null_mut(), &mut size);
        for _ in 0..3 {
            let mut buf = vec![0u32; (size as usize).div_ceil(4) + 1];
            match read(buf.as_mut_ptr().cast(), &mut size) {
                0 => return buf,
                ERROR_INSUFFICIENT_BUFFER => continue,
                _ => break,
            }
        }
        Vec::new()
    }

    /// Port d'une ligne de table : octets de poids faible, ordre réseau.
    fn port_of(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    /// Numéros des processus qui écoutent sur `port` (IPv4 et IPv6).
    pub fn pids(proto: Proto, port: u16) -> Vec<u32> {
        let mut pids = Vec::new();
        for (family, row_words, port_at, pid_at) in match proto {
            // MIB_UDPROW_OWNER_PID : adresse, port, pid ; MIB_UDP6ROW_OWNER_PID : adresse (16),
            // portée, port, pid. MIB_TCPROW_OWNER_PID : état, adresse, port, adresse et port
            // distants, pid ; MIB_TCP6ROW_OWNER_PID : adresse (16), portée, port, adresse
            // distante (16), portée, port, état, pid.
            Proto::Udp => [(AF_INET, 3usize, 1usize, 2usize), (AF_INET6, 7, 5, 6)],
            Proto::Tcp => [(AF_INET, 6, 2, 5), (AF_INET6, 14, 5, 13)],
        } {
            let buf = table(|p, size| {
                // SAFETY : tampon de `size` octets au moins (ou nul pour la taille).
                unsafe {
                    match proto {
                        Proto::Udp => GetExtendedUdpTable(p, size, 0, u32::from(family), UDP_TABLE_OWNER_PID, 0),
                        Proto::Tcp => GetExtendedTcpTable(p, size, 0, u32::from(family), TCP_TABLE_OWNER_PID_LISTENER, 0),
                    }
                }
            });
            let Some(&count) = buf.first() else { continue };
            for row in buf[1..].chunks_exact(row_words).take(count as usize) {
                if port_of(row[port_at]) == port {
                    pids.push(row[pid_at]);
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Nom du programme du processus `pid`.
    pub fn exe_name(pid: u32) -> Option<String> {
        // SAFETY : instantané fermé en fin de fonction ; structure initialisée avec sa taille.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            while ok {
                if e.th32ProcessID == pid {
                    let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                    found = Some(String::from_utf16_lossy(&e.szExeFile[..len]));
                    break;
                }
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
            found
        }
    }

    fn wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY : chaîne terminée par un zéro fournie par l'API des services.
        unsafe {
            let len = (0..).take_while(|i| *p.add(*i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    /// Services actifs, avec le processus qui les héberge.
    pub fn services() -> Vec<(u32, Service)> {
        let mut out = Vec::new();
        // SAFETY : gestionnaire de services fermé en fin de fonction ; tampon aligné et
        // de la taille demandée par l'API ; lecture des `count` entrées renvoyées.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
            if scm.is_null() {
                return out;
            }
            let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
            let _ = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, std::ptr::null_mut(), 0, &mut needed, &mut count, &mut resume, std::ptr::null());
            let mut buf = vec![0u64; (needed as usize).div_ceil(8) + 64];
            resume = 0;
            let ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed, &mut count, &mut resume, std::ptr::null());
            if ok != 0 || windows_sys::Win32::Foundation::GetLastError() == ERROR_MORE_DATA {
                let list = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
                for s in list {
                    out.push((s.ServiceStatusProcess.dwProcessId, Service { name: wide(s.lpServiceName), display: wide(s.lpDisplayName) }));
                }
            }
            CloseServiceHandle(scm);
        }
        out
    }

    /// Instance administrateur : arrête le service `name`.
    pub fn stop_service(name: &str) -> Result<(), String> {
        let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY : poignées fermées avant de sortir ; nom terminé par un zéro.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_STOP);
            let result = if svc.is_null() {
                Err(std::io::Error::last_os_error().to_string())
            } else {
                let mut status: SERVICE_STATUS = std::mem::zeroed();
                let r = if ControlService(svc, SERVICE_CONTROL_STOP, &mut status) != 0 || windows_sys::Win32::Foundation::GetLastError() == ERROR_SERVICE_NOT_ACTIVE {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error().to_string())
                };
                CloseServiceHandle(svc);
                r
            };
            CloseServiceHandle(scm);
            result
        }
    }

    /// Instance administrateur : ferme le processus `pid`.
    pub fn end_process(pid: u32) -> Result<(), String> {
        // SAFETY : poignée fermée après l'appel.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let ok = TerminateProcess(h, 1) != 0;
            let err = std::io::Error::last_os_error();
            CloseHandle(h);
            if ok {
                Ok(())
            } else {
                Err(err.to_string())
            }
        }
    }
}

/// Processus (autres que ce programme) qui tiennent `port`, avec leurs services.
#[cfg(windows)]
pub fn owners(proto: Proto, port: u16) -> Vec<Owner> {
    let pids: Vec<u32> = native::pids(proto, port).into_iter().filter(|pid| *pid != std::process::id() && *pid != 0).collect();
    if pids.is_empty() {
        return Vec::new();
    }
    let services = native::services();
    pids.into_iter()
        .filter_map(|pid| {
            let exe = native::exe_name(pid)?;
            let services = services.iter().filter(|(p, s)| *p == pid && valid_service_name(&s.name)).map(|(_, s)| s.clone()).collect();
            Some(Owner { pid, exe, services })
        })
        .collect()
}

#[cfg(not(windows))]
pub fn owners(_proto: Proto, _port: u16) -> Vec<Owner> {
    Vec::new()
}

/// Arrête le service Windows `name` (droits d'administration demandés).
#[cfg(windows)]
pub fn stop_service(name: &str) -> Result<(), String> {
    if !valid_service_name(name) {
        return Err("nom de service invalide".into());
    }
    crate::admin_task::run(&crate::admin_task::Task::StopService(name.to_string()))
}

/// Ferme le programme `pid` (droits d'administration demandés).
#[cfg(windows)]
pub fn end_process(pid: u32) -> Result<(), String> {
    if !killable(pid) {
        return Err("processus protégé".into());
    }
    crate::admin_task::run(&crate::admin_task::Task::EndProcess(pid))
}

/// Instance administrateur (voir `admin_task`).
#[cfg(windows)]
pub fn admin_stop_service(name: &str) -> Result<(), String> {
    native::stop_service(name)
}

/// Instance administrateur (voir `admin_task`).
#[cfg(windows)]
pub fn admin_end_process(pid: u32) -> Result<(), String> {
    native::end_process(pid)
}

#[cfg(not(windows))]
pub fn stop_service(_name: &str) -> Result<(), String> {
    Err("non disponible".into())
}

#[cfg(not(windows))]
pub fn end_process(_pid: u32) -> Result<(), String> {
    Err("non disponible".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_and_labels() {
        assert!(valid_service_name("SharedAccess") && !valid_service_name("a b") && !valid_service_name("x';calc;'"));
        let o = Owner { pid: 9, exe: "svchost.exe".into(), services: vec![Service { name: "SharedAccess".into(), display: "Partage de connexion Internet (ICS)".into() }] };
        assert_eq!(o.label(), "Partage de connexion Internet (ICS) (SharedAccess)");
        assert_eq!(Owner { pid: 9, exe: "vmnat.exe".into(), services: vec![] }.label(), "vmnat.exe (PID 9)");
        assert!(!killable(0) && !killable(4) && !killable(std::process::id()) && killable(1234));
    }

    /// Machine réelle : un port UDP ouvert par ce test est retrouvé avec ce programme
    /// (exclu de `owners`, donc lu directement), et les services actifs sont lisibles.
    #[cfg(windows)]
    #[test]
    fn real_port_owner_and_services() {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        assert!(native::pids(Proto::Udp, port).contains(&std::process::id()));
        let tcp = std::net::TcpListener::bind("[::]:0").unwrap();
        let tport = tcp.local_addr().unwrap().port();
        assert!(native::pids(Proto::Tcp, tport).contains(&std::process::id()));
        assert!(native::exe_name(std::process::id()).is_some_and(|n| n.ends_with(".exe")));
        let services = native::services();
        assert!(services.iter().any(|(pid, s)| *pid > 0 && !s.name.is_empty() && !s.display.is_empty()));
    }
}
