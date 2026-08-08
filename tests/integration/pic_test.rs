use rustpack::builder::{build, BuildConfig};
use rustpack::encode::EncodingType;
use rustpack::injection::InjectionMethod;
use rustpack::input::InputFormat;
use rustpack::output::OutputFormat;

fn pic_config(input: std::path::PathBuf, output: std::path::PathBuf) -> BuildConfig {
    BuildConfig {
        input_file: input,
        output_file: output,
        input_format: InputFormat::Shellcode,
        output_format: OutputFormat::Pic,
        encoding: EncodingType::IntArray,
        injection_method: InjectionMethod::LocalCrt,
        shellcode_file: None,
        reg_payload: None,
        shellcode_url: None,
        sandbox: Some("Threshold".to_string()),
        env_domain: None,
        env_host: None,
        kill_date: Some("2030-01-01".to_string()),
        amsi_bypass: false,
        etw_bypass: false,
        unhook_dll: None,
        interactive_ps: false,
        icon_path: None,
        clone_metadata_path: None,
    }
}

#[test]
fn native_pic_build_is_flat_and_compact() {
    if std::process::Command::new("x86_64-w64-mingw32-gcc")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping native PIC integration test: MinGW x64 compiler is unavailable");
        return;
    }

    let temp_dir =
        std::env::temp_dir().join(format!("rustpack_pic_test_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let input = temp_dir.join("return.bin");
    let output = temp_dir.join("packed.bin");
    std::fs::write(&input, [0xc3]).unwrap();

    let result = build(&pic_config(input, output.clone())).expect("native PIC build failed");
    let artifact = std::fs::read(&output).unwrap();
    assert_eq!(artifact[0], 0xe9, "PIC must start with its entry jump");
    assert!(
        !artifact.starts_with(b"MZ"),
        "PIC must not contain a PE header"
    );
    assert!(
        artifact.len() < 16 * 1024,
        "one-byte PIC wrapper is unexpectedly large"
    );
    assert!(result.loader_source.contains("PIC_ENTRY void pic_entry"));
    assert!(result.loader_source.contains("static u32 run_payload"));

    let _ = std::fs::remove_dir_all(temp_dir);
}

#[test]
fn native_pic_rejects_remote_injection() {
    let temp_dir =
        std::env::temp_dir().join(format!("rustpack_pic_reject_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let input = temp_dir.join("return.bin");
    let output = temp_dir.join("packed.bin");
    std::fs::write(&input, [0xc3]).unwrap();
    let mut config = pic_config(input, output);
    config.injection_method = InjectionMethod::PoolParty {
        target: "explorer.exe".to_string(),
    };
    let error = match build(&config) {
        Ok(_) => panic!("PIC remote injection should be rejected"),
        Err(error) => error,
    };
    assert!(error
        .to_string()
        .contains("remote injection belongs to the consuming loader"));
    let _ = std::fs::remove_dir_all(temp_dir);
}
