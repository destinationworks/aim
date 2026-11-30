#[cfg(unix)]
mod unix {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::process::Command;

    use aim_server::config::ServerConfig;

    fn run_server(args: &[&str]) {
        let output = Command::new(env!("CARGO_BIN_EXE_aim-server"))
            .args(args)
            .output()
            .expect("start aim-server CLI");
        assert!(
            output.status.success(),
            "aim-server {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn assert_service_readable_config(path: &Path) -> ServerConfig {
        let metadata = fs::metadata(path).expect("server config exists");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o640);
        let parent = fs::metadata(path.parent().unwrap()).unwrap();
        assert_ne!(parent.permissions().mode() & 0o2000, 0);
        assert_eq!(metadata.gid(), parent.gid());

        // Exercise the same trusted-config read path used by the service.
        ServerConfig::load(path).expect("service can reopen server config")
    }

    fn initialize_config(config: &Path, root: &Path) {
        run_server(&[
            "init-config",
            "--config",
            config.to_str().unwrap(),
            "--data-dir",
            root.join("data").to_str().unwrap(),
            "--tls-cert",
            root.join("server.crt").to_str().unwrap(),
            "--tls-key",
            root.join("server.key").to_str().unwrap(),
        ]);
    }

    #[test]
    fn keygen_and_revoke_keep_server_config_readable_by_service() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config = root.join("server.toml");
        let client_key = root.join("host.key");

        initialize_config(&config, root);
        assert_eq!(
            fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Model the installer's one-time change from a private standalone
        // config to the root-owned, service-group-readable Linux config.
        fs::set_permissions(root, fs::Permissions::from_mode(0o2750)).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o640)).unwrap();

        let initial = assert_service_readable_config(&config);
        assert!(initial.keys.is_empty());

        run_server(&[
            "keygen",
            "--config",
            config.to_str().unwrap(),
            "--host",
            "workstation",
            "--out-key",
            client_key.to_str().unwrap(),
        ]);
        let after_keygen = assert_service_readable_config(&config);
        assert_eq!(after_keygen.keys.len(), 1);
        assert!(after_keygen.keys[0].enabled);
        assert_eq!(
            fs::metadata(&client_key).unwrap().permissions().mode() & 0o777,
            0o600
        );

        run_server(&[
            "revoke",
            "--config",
            config.to_str().unwrap(),
            "--host",
            "workstation",
        ]);
        let after_revoke = assert_service_readable_config(&config);
        assert_eq!(after_revoke.keys.len(), 1);
        assert!(!after_revoke.keys[0].enabled);
    }

    #[test]
    fn standalone_key_admin_keeps_server_config_private() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config = root.join("server.toml");
        let client_key = root.join("host.key");

        initialize_config(&config, root);
        fs::set_permissions(&config, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(ServerConfig::load(&config).is_err());
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        run_server(&[
            "keygen",
            "--config",
            config.to_str().unwrap(),
            "--host",
            "workstation",
            "--out-key",
            client_key.to_str().unwrap(),
        ]);

        assert_eq!(
            fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(ServerConfig::load(&config).unwrap().keys.len(), 1);
    }

    #[test]
    fn keygen_output_and_config_failures_preserve_consistent_state() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let config_dir = root.join("config");
        let output_dir = root.join("keys");
        fs::create_dir(&config_dir).unwrap();
        fs::create_dir(&output_dir).unwrap();
        let config = config_dir.join("server.toml");
        let existing_key = output_dir.join("existing.key");

        initialize_config(&config, &config_dir);
        let lock = config_dir.join("server.lock");
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();

        // An existing target without --force must leave the key list unchanged.
        fs::write(&existing_key, b"previous-key\n").unwrap();
        fs::set_permissions(&existing_key, fs::Permissions::from_mode(0o600)).unwrap();
        let failure = Command::new(env!("CARGO_BIN_EXE_aim-server"))
            .args([
                "keygen",
                "--config",
                config.to_str().unwrap(),
                "--host",
                "workstation",
                "--out-key",
                existing_key.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!failure.status.success());
        assert!(ServerConfig::load(&config).unwrap().keys.is_empty());

        // Make config replacement fail after output staging. A new output is
        // removed, while --force restores the previous private key contents.
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let new_key = output_dir.join("new.key");
        let failure = Command::new(env!("CARGO_BIN_EXE_aim-server"))
            .args([
                "keygen",
                "--config",
                config.to_str().unwrap(),
                "--host",
                "workstation",
                "--out-key",
                new_key.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!failure.status.success());
        assert!(!new_key.exists());
        assert!(ServerConfig::load(&config).unwrap().keys.is_empty());

        let failure = Command::new(env!("CARGO_BIN_EXE_aim-server"))
            .args([
                "keygen",
                "--config",
                config.to_str().unwrap(),
                "--host",
                "workstation",
                "--out-key",
                existing_key.to_str().unwrap(),
                "--force",
            ])
            .output()
            .unwrap();
        assert!(!failure.status.success());
        assert_eq!(fs::read(&existing_key).unwrap(), b"previous-key\n");
        assert!(ServerConfig::load(&config).unwrap().keys.is_empty());

        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
