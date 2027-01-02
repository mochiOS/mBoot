use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::fs::File;
use std::path::PathBuf;

#[path = "src/effect/data_format.rs"]
mod data_format;

#[path = "src/effect/media.rs"]
mod media;

fn index_partition(name: &str, expected: &[u8]) -> Vec<u8> {
    use std::io::Read;
    println!("cargo:rerun-if-env-changed={name}");
    let path = PathBuf::from(env::var_os(name).expect("missing boot partition"));
    println!("cargo:rerun-if-changed={}", path.display());
    let mut file = File::open(path).expect("open boot partition");
    let size = usize::try_from(file.metadata().unwrap().len()).unwrap();
    let mut hashes = Vec::new();
    let mut hash = Sha256::new();
    let mut block = [0; media::UNIT];
    for pos in (0..size).step_by(media::UNIT) {
        let bytes = &mut block[..(size - pos).min(media::UNIT)];
        file.read_exact(bytes).expect("short boot partition");
        hash.update(&*bytes);
        hashes.extend_from_slice(&Sha256::digest(&*bytes));
    }
    assert_eq!(&hash.finalize()[..], expected, "partition changed before indexing");
    let index = media::Index::open(&hashes, size).expect("invalid partition size");
    let last = (size - 1) / media::UNIT * media::UNIT;
    // Exercise the firmware reader at the partition boundary before signing.
    let mut tail = vec![0xff; size - last];
    index.read_sparse(last, &mut tail, |at, bytes| {
        bytes.copy_from_slice(&block[at - last..at - last + bytes.len()]);
        Ok::<_, ()>(())
    }).unwrap();
    assert_eq!(tail, block[..size - last]);
    assert!(index.matches(last, &tail));
    hashes
}

fn main() {
    println!("cargo:rerun-if-changed=src/effect/media.rs");
    println!("cargo:rerun-if-changed=src/effect/data_format.rs");
    build_boot_logo();

    println!("cargo:rerun-if-env-changed=MBOOT_LAUNCH_MANIFEST");
    let digest = if env::var_os("CARGO_FEATURE_UEFI_APP").is_some() {
        let path = env::var("MBOOT_LAUNCH_MANIFEST")
            .expect("MBOOT_LAUNCH_MANIFEST is required for the UEFI binary");
        println!("cargo:rerun-if-changed={path}");
        Sha256::digest(fs::read(path).expect("failed to read the mBoot Launch Manifest")).into()
    } else {
        [0; 32]
    };

    // 鍵は起動バイナリに固定する。未指定なら変更規則を一切受理しない。
    println!("cargo:rerun-if-env-changed=MBOOT_CODE_RULE_KEY");
    println!("cargo:rerun-if-env-changed=MBOOT_RULE_DIGEST");
    let expected = env::var("MBOOT_RULE_DIGEST").ok();
    let key = env::var_os("MBOOT_CODE_RULE_KEY").filter(|path| !path.is_empty()).map(|path| {
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_CODE_RULE_KEY");
        if let Some(digest) = &expected {
            assert_eq!(format!("{:x}", Sha256::digest(&bytes)), *digest, "code rule key changed");
        }
        // 秘密鍵のシードも32バイトなので、公開鍵の DER だけを受け付ける。
        let prefix = [0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
        bytes.strip_prefix(&prefix)
            .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
            .expect("expected an Ed25519 public key in DER SubjectPublicKeyInfo")
    });

    if key.is_none() && expected.as_deref().is_some_and(|digest| digest != "none") {
        panic!("code rule key missing");
    }

    println!("cargo:rerun-if-env-changed=MBOOT_CODE_RULE");
    println!("cargo:rerun-if-env-changed=MBOOT_BODY_DIGEST");
    let rule = env::var_os("MBOOT_CODE_RULE").filter(|path| !path.is_empty()).map(|path| {
        assert!(key.is_some(), "MBOOT_CODE_RULE requires a pinned key");
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_CODE_RULE");
        let valid = if bytes.starts_with(b"mBoot-CpuPair-1\0") {
            (24 + 2 * 4097..=24 + 2 * 448 * 4096).contains(&bytes.len())
        } else if bytes.starts_with(b"mBoot-CodeSet-1") {
            (20 + 2 * (8 + 166)..=8 * (8 + 448 * 4096) + 20).contains(&bytes.len())
        } else if bytes.starts_with(b"mBoot-CodeList-2") || bytes.starts_with(b"mBoot-CodeList-3") {
            (4097..=448 * 4096).contains(&bytes.len())
        } else {
            (166..=4096).contains(&bytes.len())
        };
        assert!(valid, "invalid signed rule size");
        bytes
    }).unwrap_or_default();

    if let Ok(expected) = env::var("MBOOT_BODY_DIGEST") {
        let actual = if rule.is_empty() { "none".to_owned() } else {
            format!("{:x}", Sha256::digest(&rule))
        };
        assert_eq!(actual, expected, "code rule changed");
    }

    // Verify the whole pair's build digest before separating the signed lists.
    let (rule, vmx_rule) = if rule.starts_with(b"mBoot-CpuPair-1\0") {
        let svm = u32::from_le_bytes(rule[16..20].try_into().unwrap()) as usize;
        let vmx = u32::from_le_bytes(rule[20..24].try_into().unwrap()) as usize;
        assert!([svm, vmx].iter().all(|n| (4097..=448 * 4096).contains(n)));
        assert_eq!(rule.len(), 24 + svm + vmx, "invalid CPU pair length");
        let (amd, intel) = rule[24..].split_at(svm);
        assert!(amd.starts_with(b"mBoot-CodeList-3") && intel.starts_with(b"mBoot-CodeList-3"));
        (amd, intel)
    } else {
        (rule.as_slice(), &[][..])
    };

    println!("cargo:rerun-if-env-changed=MBOOT_PCI_WINDOW");
    println!("cargo:rerun-if-env-changed=MBOOT_WINDOW_DIGEST");
    let window = env::var_os("MBOOT_PCI_WINDOW").filter(|path| !path.is_empty()).map(|path| {
        assert!(env::var_os("CARGO_FEATURE_EA_PROTECTED").is_some(), "PCI window requires EA");
        assert!(key.is_some(), "PCI window requires a pinned key");
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_PCI_WINDOW");
        let record = b"mBoot-PCI-Window-1".len() + 48 + 64;
        let mut rest = bytes.as_slice();
        let mut count = 0;
        while !rest.is_empty() {
            let header = rest.get(..record).expect("truncated PCI window");
            let policy = &header[b"mBoot-PCI-Window-1".len()..];
            let extra = if matches!(policy[0], 7 | 8) {
                assert!((2..=6).contains(&policy[40]));
                usize::from(policy[40]) * 12
            } else {
                0
            };
            rest = rest.get(record + extra..).expect("truncated PCI regions");
            count += 1;
        }
        // 27 placements, each with up to two separately signed MSI windows.
        assert!((1..=27 * 3).contains(&count));
        bytes
    }).unwrap_or_default();

    if let Ok(expected) = env::var("MBOOT_WINDOW_DIGEST") {
        let actual = if window.is_empty() { "none".to_owned() } else {
            format!("{:x}", Sha256::digest(&window))
        };
        assert_eq!(actual, expected, "PCI window changed");
    }

    println!("cargo:rerun-if-env-changed=MBOOT_EXEC_PAGES");
    println!("cargo:rerun-if-env-changed=MBOOT_EXEC_DIGEST");
    let pages = env::var_os("MBOOT_EXEC_PAGES").filter(|path| !path.is_empty()).map(|path| {
        assert!(env::var_os("CARGO_FEATURE_EA_PROTECTED").is_some(), "page list requires EA");
        assert!(key.is_some(), "MBOOT_EXEC_PAGES requires a pinned key");
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_EXEC_PAGES");
        assert!((192..=677576).contains(&bytes.len()), "invalid signed page list size");
        bytes
    }).unwrap_or_default();

    if let Ok(expected) = env::var("MBOOT_EXEC_DIGEST") {
        let actual = if pages.is_empty() { "none".to_owned() } else {
            format!("{:x}", Sha256::digest(&pages))
        };
        assert_eq!(actual, expected, "executable page list changed");
    }

    println!("cargo:rerun-if-env-changed=MBOOT_LINUX_EXEC");
    println!("cargo:rerun-if-env-changed=MBOOT_LINUX_EXEC_DIGEST");
    let linux_exec = env::var_os("MBOOT_LINUX_EXEC").filter(|path| !path.is_empty()).map(|path| {
        assert!(env::var_os("CARGO_FEATURE_EA_PROTECTED").is_some(), "Linux executable list requires EA");
        assert!(key.is_some(), "MBOOT_LINUX_EXEC requires a pinned key");
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_LINUX_EXEC");
        let valid = if bytes.starts_with(b"mBoot-ExecSet-1") {
            (20 + 2 * (8 + 196)..=20 + 8 * (8 + 20636)).contains(&bytes.len())
        } else {
            (192..=20636).contains(&bytes.len())
        };
        assert!(valid, "invalid signed Linux executable list size");
        bytes
    }).unwrap_or_default();
    if let Ok(expected) = env::var("MBOOT_LINUX_EXEC_DIGEST") {
        let actual = if linux_exec.is_empty() { "none".to_owned() } else {
            format!("{:x}", Sha256::digest(&linux_exec))
        };
        assert_eq!(actual, expected, "Linux executable list changed");
    }

    println!("cargo:rerun-if-env-changed=MBOOT_LINUX_MODULES");
    println!("cargo:rerun-if-env-changed=MBOOT_LINUX_MODULES_DIGEST");
    let linux_modules = env::var_os("MBOOT_LINUX_MODULES").filter(|path| !path.is_empty()).map(|path| {
        assert!(!linux_exec.is_empty() && !rule.is_empty(), "Linux modules require protected Linux execution");
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_LINUX_MODULES");
        assert!(bytes.starts_with(b"mBoot-LinuxMod-2") && (200..=2432).contains(&bytes.len()),
                "expected signed Linux module region");
        bytes
    }).unwrap_or_default();
    if let Ok(expected) = env::var("MBOOT_LINUX_MODULES_DIGEST") {
        let actual = if linux_modules.is_empty() { "none".to_owned() } else {
            format!("{:x}", Sha256::digest(&linux_modules))
        };
        assert_eq!(actual, expected, "Linux module list changed");
    }

    println!("cargo:rerun-if-env-changed=MBOOT_DATA_POLICY");
    println!("cargo:rerun-if-env-changed=MBOOT_DATA_DIGEST");
    let data = env::var_os("MBOOT_DATA_POLICY").filter(|path| !path.is_empty()).map(|path| {
        assert!(env::var_os("CARGO_FEATURE_EA_PROTECTED").is_some(), "Data policy requires EA");
        assert!(key.is_some() && !pages.is_empty(), "Data policy requires signed pages");
        let path = PathBuf::from(path);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("cannot read MBOOT_DATA_POLICY");
        let body = bytes.get(..bytes.len().checked_sub(64).expect("missing Data policy signature"));
        assert!(body.and_then(data_format::split).is_some(), "invalid signed Data policy format");
        bytes
    }).unwrap_or_default();

    if let Ok(expected) = env::var("MBOOT_DATA_DIGEST") {
        let actual = if data.is_empty() { "none".to_owned() } else {
            format!("{:x}", Sha256::digest(&data))
        };
        assert_eq!(actual, expected, "Data policy changed");
    }

    let transfer_key = transfer_input("MBOOT_TRANSFER_KEY", 44);
    let transfer_signature = transfer_input("MBOOT_TRANSFER_SIGNATURE", 64);
    assert_eq!(transfer_key.is_empty(), transfer_signature.is_empty(), "incomplete transfer signature");
    if !transfer_key.is_empty() {
        assert!(transfer_key.starts_with(&[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0]),
            "expected Ed25519 SubjectPublicKeyInfo");
    }
    println!("cargo:rerun-if-env-changed=MBOOT_LIVE_DATA");
    let live: Option<(u64, [u8; 32])> = env::var_os("MBOOT_LIVE_DATA").map(|path| {
        println!("cargo:rerun-if-changed={}", PathBuf::from(&path).display());
        let mut source = File::open(path).expect("missing Data image");
        let mut hash = Sha256::new();
        let size = std::io::copy(&mut source, &mut hash).expect("read Data image");
        assert!(size > 0 && size % 512 == 0 && !pages.is_empty() && data.is_empty());
        (size / 512, hash.finalize().into())
    });
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is unavailable"))
        .join("launch_manifest_digest.rs");
    // 大きな一覧も整数リテラルへ展開せず、照合済みのバイト列をそのまま埋め込む。
    let (system_index, data_index) = match live {
        Some((_, digest)) => (
            index_partition("MBOOT_SYSTEM_DISK", &pages[104..136]),
            index_partition("MBOOT_LIVE_DATA", &digest),
        ),
        None => (Vec::new(), Vec::new()),
    };
    fs::write(output.with_file_name("system.index"), system_index).unwrap();
    fs::write(output.with_file_name("data.index"), data_index).unwrap();
    fs::write(output.with_file_name("boot-code-rule.bin"), rule)
        .expect("failed to write the embedded code rule");
    fs::write(output.with_file_name("boot-code-vmx.bin"), vmx_rule)
        .expect("failed to write the embedded VMX code rule");
    fs::write(
        output,
        format!(
            "pub const EMBEDDED_LAUNCH_MANIFEST_SHA256: [u8; 32] = {digest:?};\n\
             pub const TRANSFER_KEY: &[u8] = &{transfer_key:?};\n\
             pub const TRANSFER_SIGNATURE: &[u8] = &{transfer_signature:?};\n\
             pub const CODE_RULE_KEY: Option<[u8; 32]> = {key:?};\n\
             pub const BOOT_PCI_WINDOW: &[u8] = &{window:?};\n\
             pub const BOOT_DATA_POLICY: &[u8] = &{data:?};\n\
             pub const LIVE_DATA: Option<(u64, [u8; 32])> = {live:?};\n\
             pub const BOOT_EXEC_PAGES: &[u8] = &{pages:?};\n\
             pub const BOOT_LINUX_EXEC: &[u8] = &{linux_exec:?};\n\
             pub const BOOT_LINUX_MODULES: &[u8] = &{linux_modules:?};\n\
             static BOOT_CODE_BYTES: [u8; {}] = *include_bytes!(\"boot-code-rule.bin\");\n\
             pub const BOOT_CODE_RULE: &[u8] = &BOOT_CODE_BYTES;\n\
             pub const BOOT_VMX_CODE_RULE: &[u8] = include_bytes!(\"boot-code-vmx.bin\");\n",
            rule.len(),
        ),
    )
    .expect("failed to write the embedded Launch Manifest digest");
}

fn transfer_input(name: &str, size: usize) -> Vec<u8> {
    println!("cargo:rerun-if-env-changed={name}");
    let Some(path) = env::var_os(name).filter(|p| !p.is_empty()) else {
        return Vec::new();
    };
    let path = PathBuf::from(path);
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = fs::read(path).expect("cannot read transfer authorization");
    assert_eq!(bytes.len(), size, "invalid {name}");
    bytes
}

fn build_boot_logo() {
    const MAX_DIMENSION: u32 = 256;

    println!("cargo:rerun-if-env-changed=MBOOT_UI_LOGO");
    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is unavailable"),
    );
    let source = env::var_os("MBOOT_UI_LOGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../resources/system/icons/mochimochi-kun.png"));
    println!("cargo:rerun-if-changed={}", source.display());

    let (width, height, pixels) = decode_rgba(&source);
    let longest = width.max(height);
    let (output_width, output_height) = if longest <= MAX_DIMENSION {
        (width, height)
    } else {
        (
            (u64::from(width) * u64::from(MAX_DIMENSION) / u64::from(longest)) as u32,
            (u64::from(height) * u64::from(MAX_DIMENSION) / u64::from(longest)) as u32,
        )
    };
    let resized = resize_rgba(
        &pixels,
        width,
        height,
        output_width.max(1),
        output_height.max(1),
    );

    let output_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is unavailable"));
    fs::write(output_dir.join("boot-logo.rgba"), resized)
        .expect("failed to write converted boot logo");
    fs::write(
        output_dir.join("boot_logo.rs"),
        format!(
            "pub const BOOT_LOGO_WIDTH: u32 = {output_width};\n\
             pub const BOOT_LOGO_HEIGHT: u32 = {output_height};\n\
             pub static BOOT_LOGO_RGBA: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/boot-logo.rgba\"));\n"
        ),
    )
    .expect("failed to write boot logo metadata");
}

fn decode_rgba(path: &PathBuf) -> (u32, u32, Vec<u8>) {
    let mut decoder = png::Decoder::new(File::open(path).expect("failed to open boot logo"));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .expect("failed to read boot logo metadata");
    let mut decoded = vec![0; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut decoded)
        .expect("failed to decode boot logo");
    let source = &decoded[..info.buffer_size()];
    let pixel_count = usize::try_from(info.width)
        .expect("boot logo width is too large")
        .checked_mul(usize::try_from(info.height).expect("boot logo height is too large"))
        .expect("boot logo dimensions overflow");
    let mut rgba = Vec::with_capacity(pixel_count * 4);

    match info.color_type {
        png::ColorType::Rgba => rgba.extend_from_slice(source),
        png::ColorType::Rgb => {
            for pixel in source.chunks_exact(3) {
                rgba.extend_from_slice(&[pixel[0], pixel[1], pixel[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for pixel in source.chunks_exact(2) {
                rgba.extend_from_slice(&[pixel[0], pixel[0], pixel[0], pixel[1]]);
            }
        }
        png::ColorType::Grayscale => {
            for value in source {
                rgba.extend_from_slice(&[*value, *value, *value, 255]);
            }
        }
        png::ColorType::Indexed => panic!("boot logo palette was not expanded"),
    }
    assert_eq!(rgba.len(), pixel_count * 4, "invalid boot logo data");
    (info.width, info.height, rgba)
}

fn resize_rgba(
    source: &[u8],
    width: u32,
    height: u32,
    output_width: u32,
    output_height: u32,
) -> Vec<u8> {
    if width == output_width && height == output_height {
        return source.to_vec();
    }
    let output_len = usize::try_from(output_width)
        .expect("converted boot logo width is too large")
        .checked_mul(
            usize::try_from(output_height).expect("converted boot logo height is too large"),
        )
        .and_then(|pixels| pixels.checked_mul(4))
        .expect("converted boot logo dimensions overflow");
    let mut output = vec![0; output_len];
    for y in 0..output_height {
        let source_y = sample_coordinate(y, output_height, height);
        for x in 0..output_width {
            let source_x = sample_coordinate(x, output_width, width);
            let pixel = sample_premultiplied(source, width, height, source_x, source_y);
            let offset = (usize::try_from(y).unwrap() * usize::try_from(output_width).unwrap()
                + usize::try_from(x).unwrap())
                * 4;
            output[offset..offset + 4].copy_from_slice(&pixel);
        }
    }
    output
}

fn sample_coordinate(index: u32, output_size: u32, source_size: u32) -> u64 {
    const ONE: u64 = 1 << 16;
    let centered =
        (u64::from(index) * 2 + 1) * u64::from(source_size) * ONE / (u64::from(output_size) * 2);
    centered
        .saturating_sub(ONE / 2)
        .min(u64::from(source_size - 1) * ONE)
}

fn sample_premultiplied(source: &[u8], width: u32, height: u32, x: u64, y: u64) -> [u8; 4] {
    const ONE: u64 = 1 << 16;
    let x0 = u32::try_from(x >> 16).unwrap().min(width - 1);
    let y0 = u32::try_from(y >> 16).unwrap().min(height - 1);
    let x1 = x0.saturating_add(1).min(width - 1);
    let y1 = y0.saturating_add(1).min(height - 1);
    let fraction_x = x & (ONE - 1);
    let fraction_y = y & (ONE - 1);
    let weights = [
        (ONE - fraction_x) * (ONE - fraction_y),
        fraction_x * (ONE - fraction_y),
        (ONE - fraction_x) * fraction_y,
        fraction_x * fraction_y,
    ];
    let coordinates = [(x0, y0), (x1, y0), (x0, y1), (x1, y1)];
    let mut alpha = 0_u64;
    let mut premultiplied = [0_u64; 3];
    for (weight, (sample_x, sample_y)) in weights.into_iter().zip(coordinates) {
        let offset = (usize::try_from(sample_y).unwrap() * usize::try_from(width).unwrap()
            + usize::try_from(sample_x).unwrap())
            * 4;
        let sample_alpha = u64::from(source[offset + 3]);
        alpha += sample_alpha * weight;
        for channel in 0..3 {
            premultiplied[channel] += u64::from(source[offset + channel]) * sample_alpha * weight;
        }
    }
    let weight_scale = ONE * ONE;
    let output_alpha = ((alpha + weight_scale / 2) / weight_scale).min(255);
    if alpha == 0 {
        return [0, 0, 0, 0];
    }
    [
        ((premultiplied[0] + alpha / 2) / alpha).min(255) as u8,
        ((premultiplied[1] + alpha / 2) / alpha).min(255) as u8,
        ((premultiplied[2] + alpha / 2) / alpha).min(255) as u8,
        output_alpha as u8,
    ]
}
