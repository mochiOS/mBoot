//! mBoot が認証した一覧を再符号化せず、IPM のホスト試験に渡す。
use ed25519_dalek::{Signer, SigningKey};
use mboot::effect::linux_module::{measure, Catalog};
use mboot::memory::{CodeRanges, NestedPageResources, NestedPageTable};
use mboot::BackendKind;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn module_sources() -> ([Vec<u8>; 2], Option<Vec<u8>>) {
    let Some(value) = std::env::var_os("MBOOT_MODULE_PAIR") else {
        return ([b"base".to_vec(), b"child".to_vec()], None);
    };

    let paths: Vec<_> = std::env::split_paths(&value).collect();
    assert_eq!(paths.len(), 2);
    let sources = [std::fs::read(&paths[0]).unwrap(), std::fs::read(&paths[1]).unwrap()];
    let result = Command::new("python3")
        .args(["-B", "scripts/test-linux-module-list.py"])
        .args(paths)
        .stderr(Stdio::inherit())
        .output()
        .unwrap();
    assert!(result.status.success());
    (sources, Some(result.stdout))
}

#[repr(align(4096))]
struct Page([u8; 4096]);

// 試験が RAM と全変換表を占有する。vCPU と DMA は動作しない。
fn frozen_measurements(catalog: &Catalog<'_>, sources: &[Vec<u8>; 2], backend: BackendKind) -> Vec<u8> {
    let mut tables = [const { Page([0; 4096]) }; 6];
    let mut ram = [const { Page([0; 4096]) }; 5];
    let layout = NestedPageResources {
        root: tables[0].0.as_mut_ptr() as u64,
        level3: tables[1].0.as_mut_ptr() as u64, level3_pages: 1,
        level2: tables[2].0.as_mut_ptr() as u64, level2_pages: 1,
        level1: tables[3].0.as_mut_ptr() as u64, level1_pages: 1,
        device_level1: tables[4].0.as_mut_ptr() as u64, device_level1_pages: 1,
        device_state: tables[5].0.as_mut_ptr() as u64,
        guest_base: ram.as_mut_ptr() as u64, guest_pages: ram.len(),
    };
    let mut code = CodeRanges::default();
    code.insert(0x4000, 4096).unwrap();
    code.coalesce().unwrap();
    let table = unsafe { NestedPageTable::initialize_with_linux_code(backend, layout, code) }.unwrap();
    let mut reservation = unsafe { table.reserve_linux_modules(catalog, catalog.region().unwrap()) }.unwrap();

    let mut measured = Vec::new();
    let mut frozen = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        let mut pages = unsafe { reservation.begin(&table, index) }.unwrap();
        let start = pages.range().start() as usize / 4096;
        let end = start + pages.range().length() as usize / 4096;
        for number in start..end {
            ram[number].0.fill(number as u8);
        }
        unsafe { pages.freeze(&table) }.unwrap();
        measured.extend(Sha256::digest(source));
        measured.extend(unsafe { pages.measure(&table) }.unwrap());
        frozen.push(pages);
    }

    // 測定段階ではまだ IPM の承認がないため、実行権限を付けずに回収する。
    for mut pages in frozen.into_iter().rev() {
        unsafe { pages.detach(&table) }.unwrap();
        unsafe { pages.retire(&table, &mut reservation) }.unwrap();
    }
    assert!(ram[1..4].iter().all(|page| page.0 == [0; 4096]));
    measured
}

#[test]
#[ignore = "make linux-module-test で IPM のホスト試験と一緒に実行する"]
fn signed_catalog_reaches_ipm() {
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut seed).unwrap();
    let signer = SigningKey::from_bytes(&seed);
    let key = signer.verifying_key().to_bytes();
    let mut kernel = [0; 32];
    kernel[0] = 8;
    let owner = 5u32;

    let mut file = Vec::from(*b"mBoot-LinuxMod-2");
    file.extend(owner.to_le_bytes());
    file.extend(2u32.to_le_bytes());
    file.extend(kernel);
    file.extend(0x1000u64.to_le_bytes());
    let (sources, generated) = module_sources();
    let base = [(0x1000, &[1; 4096])];
    let child = [(0x2000, &[2; 4096]), (0x3000, &[3; 4096])];
    let mut measurements = Vec::new();
    for (source, pages, dependencies) in [
        (&sources[0], base.as_slice(), 0u32),
        (&sources[1], child.as_slice(), 1u32),
    ] {
        let (digest, count) = measure(pages.iter().copied()).unwrap();
        file.extend(Sha256::digest(source));
        file.extend(digest);
        file.extend(count.to_le_bytes());
        file.extend(dependencies.to_le_bytes());

        // 入力ページから独立に照合値を生成し、配置とバイト順も検査する。
        let mut frozen = Sha256::new();
        for (address, page) in pages {
            frozen.update(address.to_le_bytes());
            frozen.update(page);
        }
        measurements.extend(Sha256::digest(source));
        measurements.extend(frozen.finalize());
    }

    // 実物の .ko を指定したときは、署名対象の全バイトを別実装と照合する。
    if let Some(body) = generated {
        assert_eq!(body, file);
        file = body;
    }

    // 署名は正しいが、2 行目が自分自身に依存する一覧も IPM に渡す。
    let mut cycle = file.clone();
    let dependencies = cycle.len() - 4;
    cycle[dependencies..].copy_from_slice(&2u32.to_le_bytes());
    cycle.extend(signer.sign(&cycle).to_bytes());
    let invalid = Catalog::verify(&cycle, key, owner, kernel, false).unwrap();

    file.extend(signer.sign(&file).to_bytes());
    assert!(Catalog::verify(&file, key, owner, kernel, true).is_err());
    file[56] ^= 1;
    assert!(Catalog::verify(&file, key, owner, kernel, false).is_err());
    file[56] ^= 1;
    let catalog = Catalog::verify(&file, key, owner, kernel, false).unwrap();

    let region = catalog.region().unwrap();
    assert_eq!((region.start(), region.length()), (0x1000, 3 * 4096));
    assert_eq!(catalog.below_staging(0x4000), Ok(0x1000));
    assert!(catalog.below_staging(0x3000).is_err());
    assert!(catalog.below_staging(0x5000).is_err());

    let frozen = frozen_measurements(&catalog, &sources, BackendKind::AmdSvm);
    assert_eq!(frozen, measurements);
    assert_eq!(frozen, frozen_measurements(&catalog, &sources, BackendKind::IntelVmx));

    let mut ipm = Command::new(std::env::var_os("IPM_MODULE_TEST").unwrap())
        .arg("--verified-catalog")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = ipm.stdin.take().unwrap();
    input.write_all(invalid.body()).unwrap();
    input.write_all(catalog.body()).unwrap();
    input.write_all(&frozen).unwrap();
    drop(input);
    assert!(ipm.wait().unwrap().success());
}
