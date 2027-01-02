#!/usr/bin/env perl

use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(dirname);
use File::Copy qw(copy move);
use File::Compare qw(compare);
use File::Temp ();
use File::Path qw(make_path remove_tree);
use File::Spec;
use FindBin;
use lib $FindBin::Bin;
use MbootConfig qw(read_mboot_config data_policy_body);
use Digest::SHA qw(sha256_hex);

my ($config_file, $mnu_dir, $system_dir, $output_file, $pxe_output, $uefi_net_output);
my ($system_only, $manifest_only);
while (@ARGV) {
    my $argument = shift @ARGV;
    if ($argument eq '--config') {
        $config_file = shift @ARGV;
    }
    elsif ($argument eq '--mnu-dir') {
        $mnu_dir = shift @ARGV;
    }
    elsif ($argument eq '--system-dir') {
        $system_dir = shift @ARGV;
    }
    elsif ($argument eq '--manifest-only') {
        $manifest_only = 1;
    }
    elsif ($argument eq '--system-only') {
        $system_only = 1;
    }
    elsif ($argument eq '--output') {
        $output_file = shift @ARGV;
    }
    elsif ($argument eq '--pxe-output') {
        $pxe_output = shift @ARGV;
    }
    elsif ($argument eq '--uefi-net-output') {
        $uefi_net_output = shift @ARGV;
    }
    else {
        die "unknown argument: $argument\n";
    }
}
defined $config_file && defined $mnu_dir && defined $system_dir && defined $output_file
    or die "usage: $0 --config FILE --mnu-dir DIR --system-dir DIR --output FILE [--system-only|--manifest-only] [--pxe-output DIR] [--uefi-net-output DIR]\n";

$config_file = absolute_existing($config_file);
$mnu_dir = absolute_existing($mnu_dir);
$system_dir = absolute_existing($system_dir);
my $mboot_dir = abs_path("$FindBin::Bin/..");
$output_file = absolute_output($output_file);
$pxe_output = absolute_output($pxe_output) if defined $pxe_output;
$uefi_net_output = absolute_output($uefi_net_output) if defined $uefi_net_output;
defined $pxe_output && $pxe_output eq '/'
    and die "PXE output directory must not be the filesystem root\n";
defined $uefi_net_output && $uefi_net_output eq '/'
    and die "UEFI network output directory must not be the filesystem root\n";
die "select a single output type\n" if ($manifest_only && $system_only)
    || (($manifest_only || $system_only) && (defined $pxe_output || defined $uefi_net_output));
my $config = read_mboot_config($config_file);
check_data_policy($config);

my $cargo = $ENV{MBOOT_HOST_CARGO} // 'cargo';
for my $command ($cargo, qw(truncate mkfs.vfat mmd mcopy sgdisk dd)) {
    command_path($command) or die "required command was not found: $command\n";
}

my $output_dir = $ENV{MBOOT_OUTPUT_DIR} // "$mboot_dir/output";
$output_dir = absolute_output($output_dir);
if (defined $pxe_output
    && (path_contains($pxe_output, $output_file)
        || path_contains($pxe_output, $output_dir))) {
    die "PXE output directory must not contain the disk image or mBoot build directory\n";
}
if (defined $uefi_net_output
    && (path_contains($uefi_net_output, $output_file)
        || path_contains($uefi_net_output, $output_dir))) {
    die "UEFI network output directory must not contain the disk image or mBoot build directory\n";
}
my $work = "$output_dir/image-work";
my $target = "$output_dir/target";
my $network_target = "$output_dir/target-network";
my $esp = "$work/esp.img";
my $manifest = "$output_dir/launch.manifest";
make_path($work, dirname($output_file));
my $pxe_stage;
if (defined $pxe_output) {
    $pxe_stage = "$pxe_output.new.$$";
    remove_tree($pxe_stage) if -e $pxe_stage;
    make_path($pxe_stage);
}
my $uefi_net_stage;
if (defined $uefi_net_output) {
    $uefi_net_stage = "$uefi_net_output.new.$$";
    remove_tree($uefi_net_stage) if -e $uefi_net_stage;
    make_path($uefi_net_stage);
}

my $toolchain = "+$config->{toolchain}";
my @mnu_patches = (
    '--config', qq{patch."https://github.com/mochiOS/mnu".mnu-abi.path="$mnu_dir/crates/abi"},
    '--config', qq{patch."https://github.com/mochiOS/mnu".mnu-time-core.path="$mnu_dir/crates/time-core"},
);
my $system_manifest = "$system_dir/Cargo.toml";
my $protected = $config->{protected};
my $features = $protected ? 'ea-protected' : 'uefi-app';
# 固定の PCI 配置は同梱の QEMU 試験イメージだけに組み込む。
my $physical_pci = grep { exists $_->{placement} } @{$config->{devices}};
my $qemu_nvme = $protected && $config->{version} == 7 && !$physical_pci;
if ($qemu_nvme) {
    my @profiles = qw(qemu-isolated-nvme qemu-isolated-pair qemu-isolated-pair-images);
    die "isolated NVMe requires a QEMU test profile\n"
        unless grep { $config_file eq abs_path("$FindBin::Bin/../config/$_.toml") } @profiles;
    $features .= ',qemu-nvme-test';
}
if (($ENV{MBOOT_TEST_QEMU_BOOTSTRAP} // '0') eq '1') {
    die "bootstrap diagnostics require the QEMU test profile\n"
        if $protected || $config_file ne abs_path("$FindBin::Bin/../config/qemu.toml");
    $features .= ',qemu-bootstrap-test';
}
my %domain_images = (
    recovery => { path => "$work/ipm/domain/RECOVERY.ELF" },
    private => { path => $ENV{MBOOT_PRIVATE_ELF} },
    ipm => { path => "$work/ipm/domain/IPM.ELF" },
    bootstrap => {
        bin => 'domain-bootstrap',
        path => "$system_dir/target/x86_64-unknown-none/release/domain-bootstrap",
    },
    'event-bootstrap' => {
        bin => 'event-bootstrap',
        path => "$system_dir/target/x86_64-unknown-none/release/event-bootstrap",
    },
    'grant-bootstrap' => {
        bin => 'grant-bootstrap',
        path => "$system_dir/target/x86_64-unknown-none/release/grant-bootstrap",
    },
    'ring-bootstrap' => {
        bin => 'ring-bootstrap',
        path => "$system_dir/target/x86_64-unknown-none/release/ring-bootstrap",
    },
    mochios => {
        path => "$system_dir/target/x86_64-unknown-none/release/mdriver-probe",
    },
    'mochios-system' => {
        path => "$system_dir/target/x86_64-unknown-none/release/mochios-system",
    },
    'block-adapter' => {
        bin => 'block-adapter',
        path => "$system_dir/target/x86_64-unknown-none/release/block-adapter",
    },
    'hardware-bootstrap' => {
        bin => 'hardware-bootstrap',
        path => "$system_dir/target/x86_64-unknown-none/release/hardware-bootstrap",
    },
    'linux-application' => { path => $ENV{MBOOT_APPLICATION_KERNEL} },
    'mdriver' => { path => $ENV{MBOOT_MDRIVER_KERNEL} },
);
my %initramfs_images = (
    'eam' => $ENV{MBOOT_IPM_MODULES},
    'linux-application' => $ENV{MBOOT_APPLICATION_INITRAMFS},
    'mdriver' => $ENV{MBOOT_MDRIVER_INITRAMFS},
    'mochios' => $ENV{MBOOT_MOCHIOS_INITFS},
);
my $prebuilt_system = $ENV{MBOOT_MOCHIOS_SYSTEM_ELF};
my $probe_feature = $config->{application_share} ? 'domain-share' :
    $config->{application_messages} ? 'domain-ipc' :
    $config->{process_control} ? 'domain-resident' : 'domain-probes';
my $linux_application = grep { $_->{image} eq 'linux-application' } @{$config->{domains}};
my $system_feature = $linux_application ? 'system-linux-application' :
    $config->{application_share} ? 'system-process-share' :
    $config->{application_messages} ? 'system-process-ipc' :
    $config->{process_control} ? 'system-process-control' :
    $config->{process_create} ? 'system-process' :
    $config->{memory_allocate} ? 'system-allocate' :
    $config->{memory_transfer} ? 'system-transfer' :
    ($config->{mnu_queries} || $config->{mnu_effects}) ? 'system-query' : 'system-domain';
my $process_test = $ENV{MBOOT_TEST_SYSTEM_PROCESS} // '0';
die "Linux application cannot use native process probes\n" if $linux_application && $process_test ne '0';
if ($config->{application_channels}) {
    $process_test =~ /\A[01789]\z/ or die "unsupported combined application test\n";
    $probe_feature .= ',domain-ipc';
    $system_feature .= ',system-process-ipc';
}
if ($process_test =~ /\A[2345]\z/) {
    $config->{application_messages} && !length($prebuilt_system // '')
        or die "process cancellation requires a source-built IPC application profile\n";
    $system_feature = $process_test eq '2' ? 'system-process-ipc-cancel' : 'system-process-ipc-exit';
    $probe_feature = 'domain-ipc-exit' if $process_test eq '3';
    if ($process_test eq '5') {
        $probe_feature = 'domain-ipc-disconnect';
        $system_feature = 'system-process-ipc-disconnect';
    }
    if ($process_test eq '4') {
        $probe_feature = 'domain-ipc-fault';
        $features .= ',ea-process-fault-test';
    }
}
if ($process_test =~ /\A[6789]\z/) {
    $config->{application_messages} && !length($prebuilt_system // '')
        or die "delayed receipt requires a source-built IPC application profile\n";
    $system_feature = 'system-process-ipc-delayed';
    $features .= ',ea-process-receipt-test' unless $process_test eq '6';
    if ($process_test eq '8' || $process_test eq '9') {
        $system_feature = 'system-process-ipc-ended';
        $probe_feature = $process_test eq '8' ? 'domain-ipc-exit' : 'domain-ipc-fault';
        $probe_feature .= ',domain-ipc-yield';
        $features .= ',ea-process-fault-test' if $process_test eq '9';
    }
    if ($config->{application_channels}) {
        $system_feature .= ',system-process-share';
        $probe_feature .= ',domain-share-test,domain-ipc-test';
        $features .= ',ea-process-share-test';
    }
}
if ($process_test eq '1') {
    $config->{process_create} && !length($prebuilt_system // '')
        or die "process test requires a source-built System and an application template\n";
    $system_feature .= ',system-process-test';
    $probe_feature = 'domain-ipc-test' if $config->{application_messages};
    if ($config->{application_share}) {
        $probe_feature = 'domain-share-test';
        $probe_feature .= ',domain-ipc-test' if $config->{application_channels};
        $features .= ',ea-process-share-test';
    }
}
if (($ENV{MBOOT_TEST_SYSTEM_ALLOCATION} // '0') eq '1') {
    $config->{memory_allocate} && !length($prebuilt_system // '')
        or die "allocation test requires a source-built System and a dedicated window\n";
    $system_feature = 'system-allocate-test';
}
my $query_test = ($ENV{MBOOT_TEST_SYSTEM_QUERY} // '0') eq '1';
my $effect_test = ($ENV{MBOOT_TEST_SYSTEM_EFFECT} // '0') eq '1';
die "select one System test\n" if $query_test && $effect_test;
if ($effect_test) {
    my $operations = join ';', map { '::ipm::Ops::' . $_ . '@32' } qw(add del set);
    ($config->{mnu_queries} // '') eq '::ipm::Ops::get'
        && ($config->{mnu_effects} // '') eq $operations && !$config->{repair_effect} && !$prebuilt_system
        or die "effect test requires a source-built System with get and add/del/set on 32\n";
    $system_feature = 'system-effect-test';
    $features .= ',ea-system-effect-test';
}
if ($query_test) {
    ($config->{mnu_queries} // '') eq '::ipm::Queries::count' && !$config->{mnu_effects}
        && !$config->{repair_effect} && !$prebuilt_system
        or die "query test requires a source-built System with only ::ipm::Queries::count\n";
    $system_feature = 'system-query-test';
    $features .= ',ea-system-query-test';
}
# Build the exact System ELF before measuring its pages for the signed image.
sub build_system {
    run_env(
        { RUSTFLAGS => '-C relocation-model=static -C link-arg=-no-pie --cfg curve25519_dalek_backend="serial"' },
        $cargo, $toolchain, 'build', '-Z', 'build-std=core,alloc', '--release',
        '--target', 'x86_64-unknown-none', '--manifest-path', $system_manifest,
        '--no-default-features', '--features', $system_feature,
        '--bin', 'mochios-system',
        '--config', qq{patch."https://github.com/mochiOS/mnu".mnu.path="$mnu_dir"},
        @mnu_patches,
    );
}

if ($system_only) {
    !length($prebuilt_system // '') && grep({ $_->{image} eq 'mochios-system' } @{$config->{domains}})
        or die "System build requires a source-built System domain\n";
    build_system();
    copy($domain_images{'mochios-system'}->{path}, $output_file) or die "copy System ELF: $!\n";
    exit 0;
}
if (defined $prebuilt_system && length $prebuilt_system) {
    $domain_images{'mochios-system'}->{path} = absolute_existing($prebuilt_system);
}
my $mochios_rootfs = $ENV{MBOOT_MOCHIOS_ROOTFS};
if (exists $config->{payload_guid}) {
    defined $mochios_rootfs && length $mochios_rootfs
        or die "mochiOS installer rootfs is required; set MOCHIOS_ROOTFS=/path/to/rootfs.img\n";
    $mochios_rootfs = absolute_existing($mochios_rootfs);
}
my %required_images;
my %required_initramfs;
for my $domain (@{$config->{domains}}) {
    if (($domain->{role} eq 'ipm') != ($domain->{image} eq 'ipm')) {
        die "IPM image and role must be selected together\n";
    }
    if ($domain->{role} eq 'driver' && $domain->{image} ne 'mdriver') {
        (my $suffix = $domain->{image}) =~ s/^mdriver-//;
        $suffix = uc($suffix);
        $domain_images{$domain->{image}} = {
            path => $ENV{"MBOOT_MDRIVER_KERNEL_$suffix"},
        };
        $initramfs_images{$domain->{initramfs}} =
            $ENV{"MBOOT_MDRIVER_INITRAMFS_$suffix"};
    }
    exists $domain_images{$domain->{image}}
        or die "no builder is available for Domain image '$domain->{image}'\n";
    $required_images{$domain->{image}} = 1;
    if (exists $domain->{initramfs}) {
        exists $initramfs_images{$domain->{initramfs}}
            or die "no builder is available for initramfs '$domain->{initramfs}'\n";
        $required_initramfs{$domain->{initramfs}} = 1;
    }
}
for my $name (sort grep { /^mdriver(?:-|$)/ } keys %required_images) {
    (my $suffix = $name) =~ s/^mdriver-?//;
    my $kernel_variable = $suffix eq '' ? 'MDRIVER_KERNEL' : 'MBOOT_MDRIVER_KERNEL_' . uc($suffix);
    my $initramfs_variable = $suffix eq '' ? 'MDRIVER_INITRAMFS' : 'MBOOT_MDRIVER_INITRAMFS_' . uc($suffix);
    defined $domain_images{$name}->{path} && length $domain_images{$name}->{path}
        or die "mDriver kernel '$name' is required; set $kernel_variable=/path/to/vmlinux\n";
    defined $initramfs_images{$name} && length $initramfs_images{$name}
        or die "mDriver initramfs '$name' is required; set $initramfs_variable=/path/to/initramfs.cpio\n";
    $domain_images{$name}->{path} = absolute_existing($domain_images{$name}->{path});
    $initramfs_images{$name} = absolute_existing($initramfs_images{$name});
}
if (length($initramfs_images{eam} // '') && !$required_initramfs{eam}) {
    die "IPM_MODULES requires an IPM Domain with initramfs = \"eam\"\n";
}
for my $name (keys %required_initramfs) {
    defined $initramfs_images{$name} && length $initramfs_images{$name}
        or die "boot module '$name' is required but no image path was supplied\n";
    $initramfs_images{$name} = absolute_existing($initramfs_images{$name});
}
# 署名した Data VM の実体をそのまま格納する。再コンパイルで測定値を変えない。
if ($required_images{'block-adapter'} && length($ENV{MBOOT_EXEC_PAGES} // '')
        && length($ENV{MBOOT_DATA_ADAPTER} // '')) {
    $domain_images{'block-adapter'} = { path => absolute_existing($ENV{MBOOT_DATA_ADAPTER}) };
}
my @native_images = grep {
    defined $domain_images{$_}->{bin} && $_ ne 'mochios-system'
} sort keys %required_images;
if (@native_images) {
    # 内容照合の試験用 VM は通常の block-adapter の出力先に置かない。
    my @output;
    my $response = $ENV{MBOOT_TEST_DATA_RESPONSE} // '';
    if (length $response) {
        die "invalid Data response fixture\n"
            unless $response =~ /\A(?:readback|disclosure)\z/ && $config->{version} == 6
                && @native_images == 1 && $native_images[0] eq 'block-adapter'
                && !length($ENV{MBOOT_EXEC_PAGES} // '');
        $probe_feature = "domain-$response-test";
        @output = ('--target-dir', "$output_dir/adapter-test");
        $domain_images{'block-adapter'}->{path} = "$output_dir/adapter-test/x86_64-unknown-none/release/block-adapter";
    }
    my @bins = map { ('--bin', $domain_images{$_}->{bin}) } @native_images;
    run_env(
        { RUSTFLAGS => '-C relocation-model=static -C link-arg=-no-pie --cfg curve25519_dalek_backend="serial"' },
        $cargo, $toolchain, 'build', '-Z', 'build-std=core,alloc', '--release',
        '--target', 'x86_64-unknown-none', '--manifest-path', $system_manifest,
        '--no-default-features', '--features', $probe_feature, @output, @bins,
        @mnu_patches,
    );
}
my $inputs = File::Temp->newdir('inputs-XXXXXXXX', DIR => $work);
my ($private_image, $private_policy) = ('', '');
if ($config->{private_application}) {
    $private_image = stage_input(absolute_existing($ENV{MBOOT_PRIVATE_ELF}), "$inputs/private.elf");
    $private_policy = stage_input(absolute_existing($ENV{MBOOT_PRIVATE_POLICY}), "$inputs/private.policy");
    $domain_images{private}->{path} = $private_image;
}
my ($process_image, $process_archive, $process_mib) = ('', '', '');
if ($config->{process_create}) {
    my ($app) = grep { $_->{role} eq 'application' } @{$config->{domains}};
    my $image = $domain_images{$app->{image}};
    if ($app->{format} eq 'linux-pvh') {
        # The native process probe requests bootstrap at a fixed native entry.
        # Never substitute it for a System that speaks the Linux launch contract.
        length($prebuilt_system // '') && $process_test eq '0'
            or die "Linux application requires a matching System image, not the native process probe\n";
        length($ENV{MBOOT_LINUX_EXEC} // '') && length($ENV{MBOOT_EXEC_PAGES} // '')
            or die "Linux application requires signed System and Linux program catalogs\n";
        $image->{path} = absolute_existing($image->{path});
        $process_archive = stage_input($initramfs_images{$app->{initramfs}}, "$inputs/application.cpio");
        $initramfs_images{$app->{initramfs}} = $process_archive;
        $process_mib = $app->{memory_mib};
    }
    $process_image = stage_input($image->{path}, "$inputs/application.elf");
    $image->{path} = $process_image;
}
if ($protected) {
    my $ipm = $ENV{IPM_DIR} // "$mboot_dir/../ipm";
    my $code_epoch = ($ENV{MBOOT_TEST_CODE_EPOCH} // '0') eq '1';
    die "code epoch test requires a signed System code rule\n"
        if $code_epoch && ($config->{version} != 6 || !length($ENV{MBOOT_EXEC_PAGES} // '')
            || !length($ENV{MBOOT_CODE_RULE} // ''));
    my $quarantine_epoch = ($ENV{MBOOT_TEST_QUARANTINE_EPOCH} // '0') eq '1';

    my $stop = $ENV{MBOOT_TEST_NVME_STOP} // '0';
    if ($stop eq '1' || $stop eq 'route') {
        die "stop test requires isolated NVMe without other faults\n"
            if $config->{version} != 7 || $quarantine_epoch || ($ENV{MBOOT_TEST_NVME_STALL} // '0') ne '0'
            || ($ENV{MBOOT_TEST_NVME_PENDING} // '0') ne '0';
        $features .= $stop eq 'route' ? ',ea-nvme-route-test' : ',ea-nvme-stop-test';
    }
    if (($ENV{MBOOT_TEST_NVME_PENDING} // '0') eq '1') {
        die "pending transaction test requires isolated NVMe\n"
            if $config->{version} != 7 || $quarantine_epoch || ($ENV{MBOOT_TEST_NVME_STALL} // '0') ne '0';
        $features .= ',ea-nvme-pending-test';
    }
    my $nvme_stall = ($ENV{MBOOT_TEST_NVME_STALL} // '0') eq '1';
    die "quarantine stall requires isolated NVMe\n" if $nvme_stall && $config->{version} != 7;
    my $stall = ($ENV{MBOOT_TEST_WINDOW_STALL} // '0') eq '1';
    if (($ENV{MBOOT_TEST_DATA_TRACE} // '0') eq '1') {
        die "Data trace requires signed ranges\n" unless $config->{data_metadata};
        $features .= ',ea-data-trace';
    }
    my $directory_stop = ($ENV{MBOOT_TEST_DIRECTORY_STOP} // '0') eq '1';
    die "directory stop requires signed Data trace\n"
        if $directory_stop && (!$config->{data_metadata} || ($ENV{MBOOT_TEST_DATA_TRACE} // '0') ne '1');
    if (($ENV{MBOOT_TEST_DIRECTORY_LOSS} // '0') eq '1') {
        die "directory reply loss requires signed Data trace without stop\n"
            if $directory_stop || !$config->{data_metadata} || ($ENV{MBOOT_TEST_DATA_TRACE} // '0') ne '1';
        $features .= ',ea-directory-loss-test';
    }
    my $sector = $ENV{MBOOT_TEST_FILE_SECTOR} // '';
    my $metadata = '';
    if ($sector =~ s/\@([0-9a-f.,]+)\z//) {
        $metadata = $1;
        die "invalid Data metadata\n"
            unless $metadata =~ /\A[0-9]{1,9}\.[0-9]{1,4}\.[0-9a-f]{64}(?:,[0-9]{1,9}\.[0-9]{1,4}\.[0-9a-f]{64})*\z/;
    }
    my ($name, $links) = ('', '');
    if ($sector =~ s/:(ipm-write-(?:test|old)):([1-9][0-9]{0,4})\z//) {
        ($name, $links) = ($1, $2);
    }
    my $observed = '';
    if ($sector =~ s/:([1-9][0-9]{0,5})\z//) {
        $observed = $1;
        die "invalid observed Data sector\n" unless length($sector) && $observed < 262144;
    }
    if (length $sector) {
        die "file sector requires the signed Data fixture\n"
            if $sector !~ /\A[1-9][0-9]{0,5}\z/ || $sector >= 262144 ||
               $config->{version} != 6 || !length($ENV{MBOOT_EXEC_PAGES} // '');
        $features .= ',ea-data-file-test';
    }
    die "quarantine epoch test requires isolated NVMe or the signed Data file fixture\n"
        if $quarantine_epoch && $config->{version} != 7 && !length($sector);
    my $moved = ($ENV{MBOOT_TEST_WINDOW_MOVED} // '0') eq '1';
    my $late_event = ($ENV{MBOOT_TEST_DATA_SLOT} // '0') eq 'late-event';
    my $start_fault = ($ENV{MBOOT_TEST_DATA_SLOT} // '0') eq 'pci-start';
    my $slot_fault = $late_event || $start_fault || ($ENV{MBOOT_TEST_DATA_SLOT} // '0') eq '1';
    my $event_fault = ($ENV{MBOOT_TEST_WINDOW_EVENT} // '0') eq '1';
    my $data_replay = $ENV{MBOOT_TEST_DATA_REPLAY} // '';
    my $window_replay = $ENV{MBOOT_TEST_WINDOW_REPLAY} // '';
    my $exec_replay = $ENV{MBOOT_TEST_EXEC_REPLAY} // '';
    if (length $exec_replay) {
        die "executable replay requires the signed System fixture without other tests\n"
            if $config->{version} != 6 || !length($ENV{MBOOT_EXEC_PAGES} // '')
            || $query_test || $effect_test || length $data_replay || length $window_replay;
        if ($exec_replay eq 'source') {
            delete $ENV{MBOOT_PRIOR_EXEC_DECISION};
        } elsif ($exec_replay ne 'replay' || ($ENV{MBOOT_PRIOR_EXEC_DECISION} // '') !~ /\A[1-9][0-9]{0,19}:[12]\z/) {
            die "expected the initial or first service decision from the previous boot\n";
        }
        $features .= ',ea-exec-replay-test';
    }
    if (length $data_replay || length $window_replay) {
        die "select only one replay scenario\n" if length $data_replay && length $window_replay;
        die "decision replay requires a signed input fixture without other faults\n"
            if $config->{version} != 9 || !length($ENV{MBOOT_PCI_WINDOW} // '') || $stall
            || $slot_fault || $event_fault || ($ENV{MBOOT_TEST_WINDOW_IDLE} // '0') eq '1';
    }
    if (length $window_replay) {
        if ($window_replay eq 'source') {
            delete $ENV{MBOOT_PRIOR_WINDOW_EPOCH};
        } elsif ($window_replay ne 'replay' || ($ENV{MBOOT_PRIOR_WINDOW_EPOCH} // '') !~ /\A[1-9][0-9]{0,19}\z/) {
            die "expected the prior boot epoch for the first device renewal\n";
        }
        $features .= ',ea-window-replay-test';
    }
    if (length $data_replay) {
        if ($data_replay eq 'source') {
            delete $ENV{MBOOT_PRIOR_DATA_DECISION};
            delete $ENV{MBOOT_PRIOR_DATA_FRAME};
        } elsif ($data_replay ne 'replay' || ($ENV{MBOOT_PRIOR_DATA_DECISION} // '') !~ /\A[1-9][0-9]{0,19}:(?:1:report-1|2:1|[1-9][0-9]{0,19}:(?:(?:report-)?[24]|(?:submit|complete)-[124]))\z/) {
            die "expected Data approval and operation from the previous boot\n";
        }
        if (($ENV{MBOOT_PRIOR_DATA_DECISION} // '') =~ /:(?:submit|complete)-/
            && ($ENV{MBOOT_PRIOR_DATA_FRAME} // '') !~ /\A[a-f0-9]{112}\z/) {
            die "expected a complete Data frame from the previous boot\n";
        }
        $features .= ',ea-data-replay-test';
    }
    if (($ENV{MBOOT_TEST_DATA_READONLY} // '0') eq '1') {
        die "read-only Data destination requires a signed input fixture without other faults\n"
            if $config->{version} != 9 || !length($ENV{MBOOT_PCI_WINDOW} // '')
            || $slot_fault || $event_fault || $stall || $moved || length $data_replay
            || length $window_replay || ($ENV{MBOOT_TEST_WINDOW_IDLE} // '0') eq '1';
        $features .= ',ea-data-readonly-test';
    }
    if ($slot_fault || $event_fault) {
        die "select a single device fault\n" if $slot_fault && $event_fault;
        die "event injection requires the signed input fixture without other faults\n"
            if $stall || ($ENV{MBOOT_TEST_WINDOW_IDLE} // '0') eq '1'
            || $config->{version} != 9 || !length($ENV{MBOOT_PCI_WINDOW} // '');
        $features .= $start_fault ? ',ea-pci-start-test'
                   : $slot_fault ? ',ea-data-slot-test' : ',ea-window-event-test';
        $features .= ',ea-late-event-test' if $late_event;
    }
    if (($ENV{MBOOT_TEST_WINDOW_IDLE} // '0') eq '1') {
        die "idle review requires the signed input fixture without a stall\n"
            if $stall || $config->{version} != 9 || !length($ENV{MBOOT_PCI_WINDOW} // '');
        $features .= ',ea-window-idle-test';
    }
    die "input backing change requires the signed input fixture without other faults\n"
        if $moved && ($stall || $slot_fault || $event_fault || length($window_replay)
            || length($data_replay) || length($exec_replay) || ($ENV{MBOOT_TEST_WINDOW_IDLE} // '0') eq '1'
            || $config->{version} != 9 || !length($ENV{MBOOT_PCI_WINDOW} // ''));
    die "IPM review stall requires the signed input fixture\n"
        if $stall && ($config->{version} != 9 || !length($ENV{MBOOT_PCI_WINDOW} // ''));
    run('cmake', '-S', $ipm, '-B', "$work/ipm", '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
        '-DIPM_TEST_CODE_EPOCH=' . ($code_epoch ? 'ON' : 'OFF'),
        '-DIPM_TEST_QUARANTINE_EPOCH=' . ($quarantine_epoch ? 'ON' : 'OFF'),
        '-DIPM_TEST_QEMU_NVME=' . ($qemu_nvme ? 'ON' : 'OFF'),
        '-DIPM_TEST_NVME_STALL=' . ($nvme_stall ? 'ON' : 'OFF'),
        '-DIPM_TEST_DIRECTORY_STOP=' . ($directory_stop ? 'ON' : 'OFF'),
        "-DIPM_TEST_FILE_SECTOR=$sector",
        "-DIPM_TEST_OBSERVED_SECTOR=$observed",
        "-DIPM_TEST_OBSERVED_NAME=$name",
        "-DIPM_TEST_OBSERVED_LINKS=$links",
        "-DIPM_TEST_FILE_METADATA=$metadata",
        '-DIPM_TEST_WINDOW_MOVED=' . ($moved ? 'ON' : 'OFF'),
        '-DIPM_TEST_WINDOW_STALL=' . ($stall ? 'ON' : 'OFF'),
        '-DIPM_BUILD_MBOOT_STATUS_GUESTS=OFF', '-DIPM_TEST_SECOND_USE=OFF',
        '-DIPM_MAPPING_LIMIT=' . $config->{mapping_limit},
        "-DIPM_PRIVATE_IMAGE=$private_image", "-DIPM_PRIVATE_POLICY=$private_policy",
        "-DIPM_PROCESS_IMAGE=$process_image",
        "-DIPM_PROCESS_INITRAMFS=$process_archive",
        "-DIPM_PROCESS_MEMORY_MIB=$process_mib",
        '-DIPM_APPLICATION_SHARE=' . $config->{application_share},
        '-DIPM_MEMORY_ALLOCATE=' . $config->{memory_allocate},
        '-DIPM_MEMORY_TRANSFER=' . $config->{memory_transfer},
        '-DIPM_RECOVERY=' . ($config->{recovery} // ''),
        '-DIPM_REPAIR_ARGUMENTS=' . ($config->{repair_arguments} // ''),
        '-DIPM_REPAIR_EFFECT=' . ($config->{repair_effect} // ''),
        '-DIPM_EXTERNAL_OBJECTS=' . ($config->{external_objects} // ''),
        '-DIPM_MNU_EFFECTS=' . ($config->{mnu_effects} // ''),
        '-DIPM_MNU_QUERIES=' . ($config->{mnu_queries} // ''));
    run('cmake', '--build', "$work/ipm", '--target', 'ipm_domain', '--parallel', '2');
}
if ($required_images{'mochios-system'} && !length($prebuilt_system // '')) {
    build_system();
}
if ($required_images{'mochios'}) {
    run_env(
        { RUSTFLAGS => '-C relocation-model=static -C link-arg=-no-pie --cfg curve25519_dalek_backend="serial"' },
        $cargo, $toolchain, 'build', '-Z', 'build-std=core,alloc', '--release',
        '--target', 'x86_64-unknown-none', '--manifest-path', $system_manifest,
        '--no-default-features', '--features', 'mdriver-probe', '--bin', 'mdriver-probe',
        @mnu_patches,
    );
}
# 並行ビルドで元のパスが差し替わっても、起動マニフェストと全媒体に同じ内容を使う。
for my $name (sort keys %required_images) {
    my $path = $domain_images{$name}->{path};
    -s $path or die "Domain image was not produced: $path\n";
    $domain_images{$name}->{path} = stage_input($path, "$inputs/image-$name");
}
for my $name (sort keys %required_initramfs) {
    $initramfs_images{$name} = stage_input($initramfs_images{$name}, "$inputs/ramdisk-$name");
}

my %destinations;
for my $domain (@{$config->{domains}}) {
    my @assets = ([$domain->{path}, "image:$domain->{image}"]);
    if (exists $domain->{initramfs}) {
        push @assets, [$domain->{initramfs_path}, "initramfs:$domain->{initramfs}"];
    }
    for my $asset (@assets) {
        my ($path, $name) = @$asset;
        defined $destinations{$path} && $destinations{$path} ne $name
            and die "different signed assets share EFI path $path\n";
        $destinations{$path} = $name;
    }
}

run(
    "$mboot_dir/scripts/create-launch-manifest.pl",
    '--config', $config_file,
    map({ ('--image', "$_=$domain_images{$_}->{path}") } sort keys %required_images),
    map({ ('--initramfs', "$_=$initramfs_images{$_}") } sort keys %required_initramfs),
    '--output', $manifest,
);

# Offline signing input only. No EFI executable, disk, or network tree is exported.
if ($manifest_only) {
    copy($manifest, $output_file) or die "copy launch manifest: $!\n";
    exit 0;
}

# 確定した全イメージのハッシュを含む起動設定に署名する。
if ($physical_pci || $config->{memory_transfer} || $config->{memory_allocate} || $config->{process_create} || $config->{private_application}) {
    my $key = $ENV{MBOOT_TRANSFER_KEY} // '';
    my $signature = $ENV{MBOOT_TRANSFER_SIGNATURE} // '';
    if (($ENV{MBOOT_DEVELOPMENT_TRANSFER} // '') eq '1') {
        die "development and external transfer keys cannot be mixed\n" if length($key) || length($signature);
        my $private = "$inputs/transfer.pem";
        $key = "$inputs/transfer.der";
        $signature = "$inputs/transfer.sig";
        run('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', $private);
        run('openssl', 'pkey', '-in', $private, '-pubout', '-outform', 'DER', '-out', $key);
        run('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', $private, '-in', $manifest, '-out', $signature);
        unlink $private or die "cannot remove development transfer key: $!\n";
    }
    else {
        die "sign $manifest and supply MBOOT_TRANSFER_KEY and MBOOT_TRANSFER_SIGNATURE\n"
            unless length($key) && length($signature);
        $key = stage_input($key, "$inputs/transfer.der");
        $signature = stage_input($signature, "$inputs/transfer.sig");
    }
    run('openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER', '-inkey', $key,
        '-in', $manifest, '-sigfile', $signature);
    $ENV{MBOOT_TRANSFER_KEY} = $key;
    $ENV{MBOOT_TRANSFER_SIGNATURE} = $signature;
}
else {
    delete @ENV{qw(MBOOT_TRANSFER_KEY MBOOT_TRANSFER_SIGNATURE)};
}

my $launch_manifest_path = '\\EFI\\MBOOT\\LAUNCH.MF';
my @network_files = ({ path => $launch_manifest_path, source => $manifest });
my %network_paths = ($launch_manifest_path => 1);
for my $domain (@{$config->{domains}}) {
    if (!$network_paths{$domain->{path}}++) {
        push @network_files, {
            path => $domain->{path},
            source => $domain_images{$domain->{image}}->{path},
        };
    }
    if (exists $domain->{initramfs} && !$network_paths{$domain->{initramfs_path}}++) {
        push @network_files, {
            path => $domain->{initramfs_path},
            source => $initramfs_images{$domain->{initramfs}},
        };
    }
}
$features .= ',require-secure-boot' if $ENV{MBOOT_REQUIRE_SECURE_BOOT}
    && $ENV{MBOOT_REQUIRE_SECURE_BOOT} ne 'development-warning';
my $uefi_rustflags = '-C panic=abort --cfg curve25519_dalek_backend="serial"';
my $network_bundle = "$output_dir/mboot.bundle";
write_network_bundle($network_bundle, \@network_files) if defined $uefi_net_stage;

run_env(
    {
        MBOOT_LAUNCH_MANIFEST => $manifest,
        RUSTFLAGS => $uefi_rustflags,
    },
    $cargo, $toolchain, 'build', '-Z', 'build-std=core,alloc,compiler_builtins',
    '--release', '--target', 'x86_64-unknown-uefi', '--target-dir', $target,
    '--package', 'mboot', '--features', $features,
    '--manifest-path', "$mboot_dir/Cargo.toml",
    @mnu_patches,
);
my $efi = "$target/x86_64-unknown-uefi/release/mboot.efi";
-s $efi or die "mBoot UEFI binary was not produced: $efi\n";

if ($ENV{MBOOT_UEFI_SIGNING_DIR}) {
    my $signed = "$ENV{MBOOT_UEFI_SIGNING_DIR}/BOOTX64.EFI";
    run('sbsign', '--key', $ENV{MBOOT_SIGN_KEY}, '--cert', $ENV{MBOOT_SIGN_CERT},
        '--output', $signed, $efi);
    run('sbverify', '--cert', $ENV{MBOOT_SIGN_CERT}, $signed);
    $efi = $signed;
} elsif ($ENV{MBOOT_REQUIRE_SECURE_BOOT}) {
    die "Secure Boot requires a signed EFI application\n";
}

if (defined $uefi_net_stage) {
    run_env(
        {
            MBOOT_LAUNCH_MANIFEST => $manifest,
            RUSTFLAGS => $uefi_rustflags,
        },
        $cargo, $toolchain, 'build', '-Z', 'build-std=core,alloc,compiler_builtins',
        '--release', '--target', 'x86_64-unknown-uefi', '--target-dir', $network_target,
        '--package', 'mboot', '--features', "$features,uefi-net",
        '--manifest-path', "$mboot_dir/Cargo.toml",
        @mnu_patches,
    );
    my $network_efi = "$network_target/x86_64-unknown-uefi/release/mboot.efi";
    -s $network_efi or die "mBoot UEFI network binary was not produced: $network_efi\n";
    copy($network_efi, "$uefi_net_stage/BOOTX64.EFI")
        or die "cannot publish UEFI network binary: $!\n";
    copy($network_bundle, "$uefi_net_stage/mboot.bundle")
        or die "cannot publish UEFI network bundle: $!\n";
    chmod 0644, "$uefi_net_stage/BOOTX64.EFI", "$uefi_net_stage/mboot.bundle"
        or die "cannot chmod UEFI network output: $!\n";
}

unlink $esp if -e $esp;
run('truncate', '-s', "$config->{esp_size_mib}M", $esp);
run('mkfs.vfat', '-F', '32', '-h', '2048', '-n', 'MOCHIOSHV', $esp);
local $ENV{MTOOLS_SKIP_CHECK} = 1;
run('mmd', '-i', $esp, '::/EFI');
run('mmd', '-i', $esp, '::/EFI/BOOT');
run('mmd', '-i', $esp, '::/EFI/MBOOT');
run('mcopy', '-i', $esp, $efi, '::/EFI/BOOT/BOOTX64.EFI');
if ($ENV{MBOOT_UEFI_SIGNING_DIR}) {
    my $public = "$ENV{MBOOT_UEFI_SIGNING_DIR}/mochiOS.cer";
    run('openssl', 'x509', '-in', $ENV{MBOOT_SIGN_CERT}, '-outform', 'DER', '-out', $public);
    run('mcopy', '-i', $esp, $public, '::/MOCHIOS.CER');
}
run('mcopy', '-i', $esp, $manifest, '::/EFI/MBOOT/LAUNCH.MF');
publish_pxe_file($pxe_stage, $efi, '/EFI/BOOT/BOOTX64.EFI') if defined $pxe_stage;
publish_pxe_file($pxe_stage, $manifest, '/EFI/MBOOT/LAUNCH.MF') if defined $pxe_stage;

my %copied_paths;
for my $domain (@{$config->{domains}}) {
    my $source = $domain_images{$domain->{image}}->{path};
    next if $copied_paths{$domain->{path}}++;
    (my $destination = $domain->{path}) =~ s{\\}{/}g;
    run('mcopy', '-i', $esp, $source, "::$destination");
    publish_pxe_file($pxe_stage, $source, $destination) if defined $pxe_stage;
    if (exists $domain->{initramfs}) {
        my $initramfs_source = $initramfs_images{$domain->{initramfs}};
        (my $initramfs_destination = $domain->{initramfs_path}) =~ s{\\}{/}g;
        run('mcopy', '-o', '-i', $esp, $initramfs_source, "::$initramfs_destination");
        publish_pxe_file($pxe_stage, $initramfs_source, $initramfs_destination)
            if defined $pxe_stage;
    }
}

# 大きな initramfs をディスク組み立て中まで残さない。
undef $inputs;

my $temporary = "$output_file.new";
unlink $temporary if -e $temporary;
my $live_data = $ENV{MBOOT_LIVE_DATA};
my $image_mib = $config->{disk_size_mib};
if (defined $live_data) {
    die "invalid live media inputs" unless exists $config->{payload_guid}
        && -s $live_data && (-s $live_data) % 512 == 0 && (-s $mochios_rootfs) % 512 == 0;
    my $minimum = $config->{esp_size_mib} + 2 + int(((-s $mochios_rootfs) + (-s $live_data) + 1048575) / 1048576);
    $image_mib = $minimum if $minimum > $image_mib;
}
run('truncate', '-s', "${image_mib}M", $temporary);
my @partition_arguments = (
    '--new=1:2048:+' . $config->{esp_size_mib} . 'M', '--typecode=1:ef00',
    "--partition-guid=1:$config->{esp_guid}", '--change-name=1:mochiOS EFI',
    '--attributes=1:set:2',
);
my ($payload_start, $data_start);
if (exists $config->{payload_guid}) {
    my $rootfs_bytes = -s $mochios_rootfs;
    defined $rootfs_bytes && $rootfs_bytes > 0
        or die "mochiOS installer rootfs is empty: $mochios_rootfs\n";
    my $rootfs_sectors = int(($rootfs_bytes + 511) / 512);
    $payload_start = 2048 + $config->{esp_size_mib} * 2048;
    my $payload_type = '6d6f6368-694f-5300-8000-6d5061727401';
    push @partition_arguments,
        "--new=2:$payload_start:+${rootfs_sectors}s", "--typecode=2:$payload_type",
        "--partition-guid=2:$config->{payload_guid}",
        '--change-name=2:mochiOS System';
    if (defined $live_data) {
        $data_start = $payload_start + $rootfs_sectors;
        my $count = (-s $live_data) / 512;
        push @partition_arguments, "--new=3:$data_start:+${count}s",
            '--typecode=3:6d6f6368-694f-5300-8000-6d5061727402', '--change-name=3:mochiOS Live Data';
    }
}
run(
    'sgdisk', '--clear', "--disk-guid=$config->{disk_guid}",
    @partition_arguments,
    $temporary,
);
run('dd', "if=$esp", "of=$temporary", 'bs=512', 'seek=2048', 'conv=notrunc', 'status=none');
unlink $esp or die "cannot remove temporary EFI partition: $!\n";
if (exists $config->{payload_guid}) {
    run('dd', "if=$mochios_rootfs", "of=$temporary", 'bs=512', "seek=$payload_start", 'conv=notrunc,sparse', 'status=none');
}
if (defined $live_data) {
    run('dd', "if=$live_data", "of=$temporary", 'bs=512', "seek=$data_start", 'conv=notrunc,sparse', 'status=none');
}
run('sgdisk', '--verify', $temporary);
verify_boot_partition($temporary, $manifest);
move($temporary, $output_file) or die "cannot publish $output_file: $!\n";
chmod 0644, $output_file or die "cannot chmod $output_file: $!\n";
print "[done] bootable image: $output_file\n";
if (defined $pxe_stage) {
    publish_ipxe_boot($pxe_stage, $output_file);
    remove_tree($pxe_output) if -e $pxe_output;
    move($pxe_stage, $pxe_output) or die "cannot publish PXE directory $pxe_output: $!\n";
    print "[done] PXE directory: $pxe_output\n";
}
if (defined $uefi_net_stage) {
    remove_tree($uefi_net_output) if -e $uefi_net_output;
    move($uefi_net_stage, $uefi_net_output)
        or die "cannot publish UEFI network directory $uefi_net_output: $!\n";
    print "[done] UEFI network directory: $uefi_net_output\n";
}

sub stage_input {
    my ($source, $destination) = @_;
    copy($source, $destination) or die "cannot stage $source: $!\n";
    compare($source, $destination) == 0 or die "input changed while staging: $source\n";
    return $destination;
}

sub write_network_bundle {
    my ($destination, $files) = @_;
    @{$files} <= 32 or die "too many files in UEFI network bundle\n";
    my $temporary = "$destination.new";
    unlink $temporary if -e $temporary;
    open my $output, '>', $temporary or die "cannot create $temporary: $!\n";
    binmode $output;
    print {$output} 'MBOOTNET', pack('v v v v V', 1, 32, scalar @{$files}, 0, 0), "\0" x 12;
    for my $file (@{$files}) {
        my $path = $file->{path};
        length($path) > 0 && length($path) <= 255
            or die "invalid UEFI network bundle path: $path\n";
        open my $input, '<', $file->{source}
            or die "cannot open $file->{source}: $!\n";
        binmode $input;
        local $/;
        my $bytes = <$input>;
        close $input or die "cannot close $file->{source}: $!\n";
        defined $bytes or die "cannot read $file->{source}\n";
        print {$output} pack('v v Q< V', length($path), 0, length($bytes), 0), $path, $bytes;
    }
    my $size = tell($output);
    defined $size && $size <= 256 * 1024 * 1024 && $size <= 0xffff_ffff
        or die "UEFI network bundle is too large\n";
    seek($output, 16, 0) or die "cannot seek in $temporary: $!\n";
    print {$output} pack('V', $size);
    close $output or die "cannot close $temporary: $!\n";
    move($temporary, $destination) or die "cannot publish $destination: $!\n";
    chmod 0644, $destination or die "cannot chmod $destination: $!\n";
}

sub publish_ipxe_boot {
    my ($root, $disk_image) = @_;
    my $pxe_image = "$root/mochiOS.img";
    link($disk_image, $pxe_image)
        || copy($disk_image, $pxe_image)
        or die "cannot publish PXE disk image $pxe_image: $!\n";
    chmod 0644, $pxe_image or die "cannot chmod $pxe_image: $!\n";

    my $script = "$root/boot.ipxe";
    open my $handle, '>', $script or die "cannot create $script: $!\n";
    print {$handle} <<'IPXE';
#!ipxe
sanboot --filename \EFI\BOOT\BOOTX64.EFI ${cwduri}/mochiOS.img
IPXE
    close $handle or die "cannot close $script: $!\n";
    chmod 0644, $script or die "cannot chmod $script: $!\n";
}

sub publish_pxe_file {
    my ($root, $source, $uefi_path) = @_;
    (my $relative = $uefi_path) =~ s{\\}{/}g;
    $relative =~ s{^/+}{};
    $relative ne '' && $relative !~ m{(?:^|/)\.\.(?:/|$)}
        or die "unsafe PXE path: $uefi_path\n";
    my $destination = "$root/$relative";
    make_path(dirname($destination));
    copy($source, $destination) or die "cannot copy $source to $destination: $!\n";
    chmod 0644, $destination or die "cannot chmod $destination: $!\n";
}

sub check_data_policy {
    my ($config) = @_;
    my $path = $ENV{MBOOT_DATA_POLICY} // '';
    my $body = data_policy_body($config);
    return if !length($body) && !length($path);
    length($body) && length($path) or die "data_metadata and MBOOT_DATA_POLICY must be supplied together\n";
    die "data_metadata conflicts with the file fixture\n" if length($ENV{MBOOT_TEST_FILE_SECTOR} // '');
    die "data_metadata requires signed executable pages\n" unless length($ENV{MBOOT_EXEC_PAGES} // '');

    $ENV{MBOOT_DATA_POLICY} = absolute_existing($path);
    open my $file, '<:raw', $path or die "cannot read $path: $!\n";
    my $size = length($body) + 64;
    my $record;
    read($file, $record, $size + 1) == $size && substr($record, 0, -64) eq $body
        or die "signed Data policy does not match data_metadata\n";
    close $file or die "cannot close $path: $!\n";

    my $digest = sha256_hex($record);
    $ENV{MBOOT_DATA_DIGEST} //= $digest;
    $ENV{MBOOT_DATA_DIGEST} eq $digest or die "Data policy changed\n";
}

sub absolute_existing {
    my ($path) = @_;
    my $absolute = abs_path($path);
    defined $absolute or die "path does not exist: $path\n";
    return $absolute;
}

sub absolute_output {
    my ($path) = @_;
    return File::Spec->canonpath(File::Spec->rel2abs($path));
}

sub path_contains {
    my ($directory, $path) = @_;
    return $path eq $directory || index($path, "$directory/") == 0;
}

sub command_path {
    my ($command) = @_;
    return $command if $command =~ m{/} && -x $command;
    for my $directory (split /:/, $ENV{PATH} // '') {
        return "$directory/$command" if -x "$directory/$command";
    }
    return;
}

sub run {
    my (@command) = @_;
    print '+ ', join(' ', map { shell_display($_) } @command), "\n";
    system @command;
    $? == 0 or die "command failed: $command[0]\n";
}

sub run_env {
    my ($environment, @command) = @_;
    local @ENV{keys %{$environment}} = values %{$environment};
    run(@command);
}

sub shell_display {
    my ($value) = @_;
    return $value if $value =~ m{^[A-Za-z0-9_./:+,=-]+$};
    $value =~ s/'/'\\''/g;
    return "'$value'";
}

# 完成したディスクから読み戻し、起動設定の各ハッシュと照合する。
sub verify_boot_partition {
    my ($disk, $path) = @_;
    my $partition = $disk . '@@' . (2048 * 512);
    open my $file, '<:raw', $path or die "cannot read $path: $!\n";
    local $/;
    my $bytes = <$file>;
    close $file or die "cannot close $path: $!\n";

    verify_efi_file($partition, '/EFI/MBOOT/LAUNCH.MF', Digest::SHA::sha256($bytes));
    my ($header, $size, $count) = unpack('x10 v v v', $bytes);
    die "unexpected launch manifest format\n"
        unless $header == 32 && $size == 384 && $count == @{$config->{domains}};

    my %checked;
    for my $index (0 .. $count - 1) {
        my $entry = substr($bytes, $header + $index * $size, $size);
        my ($image, $archive, $kernel_path, $archive_path) =
            unpack('x40 a32 x8 a32 Z80 Z80', $entry);
        for my $asset ([$kernel_path, $image], [$archive_path, $archive]) {
            my ($name, $digest) = @$asset;
            next unless length $name;
            $name =~ tr{\\}{/};
            next if exists $checked{$name} && $checked{$name} eq $digest;
            verify_efi_file($partition, $name, $digest);
            $checked{$name} = $digest;
        }
    }
    print "[done] verified EFI payloads: ", scalar(keys %checked), "\n";
}

sub verify_efi_file {
    my ($partition, $name, $expected) = @_;
    open my $stream, '-|', 'mcopy', '-i', $partition, "::$name", '-'
        or die "cannot read EFI file $name: $!\n";
    my $hash = Digest::SHA->new(256)->addfile($stream)->digest;
    close $stream or die "cannot extract EFI file $name\n";
    die "EFI payload mismatch: $name\n" unless $hash eq $expected;
}
