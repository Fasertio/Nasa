//! Builds a fixture `ReportModel` and writes a sample HTML dashboard to
//! `examples/sample-report.html`, for visual review of the blue-themed
//! design. Run with `cargo run -p nasa-report --example render_sample`.

use nasa_core::{
    AceEntry, AcePermissions, AcePrincipal, ComputerInfo, Finding, Severity, ShareAcl, ShareInfo,
};
use nasa_report::ReportModel;
use std::path::Path;

fn excessive_ace(principal: AcePrincipal, read: bool, write: bool, full_control: bool) -> AceEntry {
    AceEntry {
        principal,
        permissions: AcePermissions {
            read,
            write,
            full_control,
        },
    }
}

fn main() {
    let computers = vec![
        ComputerInfo {
            hostname: "FILESRV01".to_string(),
            dns_name: Some("filesrv01.corp.local".to_string()),
            operating_system: Some("Windows Server 2019".to_string()),
        },
        ComputerInfo {
            hostname: "FILESRV02".to_string(),
            dns_name: Some("filesrv02.corp.local".to_string()),
            operating_system: Some("Windows Server 2022".to_string()),
        },
        ComputerInfo {
            hostname: "DC01".to_string(),
            dns_name: Some("dc01.corp.local".to_string()),
            operating_system: Some("Windows Server 2019".to_string()),
        },
    ];

    let shares = vec![
        ShareInfo {
            host: "FILESRV01".to_string(),
            name: "Finance$".to_string(),
            local_path: Some(r"C:\Shares\Finance".to_string()),
            remark: Some("Finance department archive".to_string()),
            acl: ShareAcl {
                share_aces: vec![excessive_ace(AcePrincipal::Everyone, true, false, false)],
                ntfs_aces: vec![excessive_ace(
                    AcePrincipal::AuthenticatedUsers,
                    true,
                    true,
                    false,
                )],
            },
        },
        ShareInfo {
            host: "FILESRV01".to_string(),
            name: "HR$".to_string(),
            local_path: Some(r"C:\Shares\HR".to_string()),
            remark: None,
            acl: ShareAcl {
                share_aces: vec![excessive_ace(AcePrincipal::DomainUsers, false, true, false)],
                ntfs_aces: Vec::new(),
            },
        },
        ShareInfo {
            host: "FILESRV02".to_string(),
            name: "Public".to_string(),
            local_path: None,
            remark: Some("General-purpose share".to_string()),
            acl: ShareAcl {
                share_aces: vec![excessive_ace(
                    AcePrincipal::BuiltinUsers,
                    true,
                    false,
                    false,
                )],
                ntfs_aces: Vec::new(),
            },
        },
        ShareInfo {
            host: "DC01".to_string(),
            name: "NETLOGON".to_string(),
            local_path: Some(r"C:\Windows\SYSVOL\sysvol\corp.local\SCRIPTS".to_string()),
            remark: None,
            acl: ShareAcl {
                share_aces: vec![AceEntry {
                    principal: AcePrincipal::Other(r"CORP\svc-backup".to_string()),
                    permissions: AcePermissions {
                        read: true,
                        write: false,
                        full_control: false,
                    },
                }],
                ntfs_aces: Vec::new(),
            },
        },
    ];

    let findings = vec![
        Finding {
            host: "FILESRV01".to_string(),
            share: "Finance$".to_string(),
            path: r"\\FILESRV01\Finance$\budget-2026\service-accounts.txt".to_string(),
            rule_name: "plaintext-credentials".to_string(),
            triage: Severity::Black,
            description:
                "Matched pattern `password\\s*=` near: svc_backup_pw = SuperSecretPlaintext!2026 \
                 -- file also references a <script>alert('not-a-real-xss')</script> test string \
                 that should render as inert text, repeated to exercise snippet truncation: "
                    .to_string()
                    + &"filler ".repeat(30),
        },
        Finding {
            host: "FILESRV01".to_string(),
            share: "Finance$".to_string(),
            path: r"\\FILESRV01\Finance$\contracts\vendor-nda.pdf".to_string(),
            rule_name: "excessive-share-acl".to_string(),
            triage: Severity::Red,
            description: "Everyone granted read on a finance share root.".to_string(),
        },
        Finding {
            host: "FILESRV02".to_string(),
            share: "Public".to_string(),
            path: r"\\FILESRV02\Public\old-scripts\deploy.ps1".to_string(),
            rule_name: "hardcoded-connection-string".to_string(),
            triage: Severity::Yellow,
            description: "Server=sql01;Database=app;Trusted_Connection=yes;".to_string(),
        },
        Finding {
            host: "FILESRV02".to_string(),
            share: "Public".to_string(),
            path: r"\\FILESRV02\Public\readme.txt".to_string(),
            rule_name: "informational-readme".to_string(),
            triage: Severity::Green,
            description: "Share root contains a README; no action needed.".to_string(),
        },
    ];

    let model = ReportModel::from_scan(computers, shares, findings);
    let html = model.render_html();

    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    std::fs::create_dir_all(&out_dir).expect("create examples/ output dir");
    let out_path = out_dir.join("sample-report.html");
    std::fs::write(&out_path, &html).expect("write sample-report.html");

    println!("wrote {}", out_path.display());
}
