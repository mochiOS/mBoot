#!/usr/bin/env perl

use strict;
use warnings;
use File::Temp;
use FindBin;
use lib $FindBin::Bin;
use MbootConfig qw(read_mboot_config data_policy_body);
use Test::More;
use Digest::SHA qw(sha256_hex);

my $config = "$FindBin::Bin/../config/qemu-protected.toml";
open my $input, '<', $config or die "$config: $!\n";
my $source = do { local $/; <$input> };
close $input;

ok(read_mboot_config($config)->{protected}, 'protected profile');
ok(read_mboot_config("$FindBin::Bin/../config/qemu-ea-modules.toml")->{protected},
    'signed IPM boot modules');
ok(!read_mboot_config("$FindBin::Bin/../config/qemu.toml")->{protected}, 'legacy profile');

sub rejects {
    my ($text, $reason) = @_;
    my $file = File::Temp->new();
    print {$file} $text;
    close $file;
    eval { read_mboot_config($file->filename) };
    like($@, $reason, "$reason");
}

for my $policy ('always', 'on-failure') {
    my $restart = $source;
    $restart =~ s/(role = "application".*?restart = )"never"\nmax_restarts = 0/$1"$policy"\nmax_restarts = 1/s
        or die "application restart policy missing";
    rejects($restart, qr/protected Domains require restart = never/);
}

is(read_mboot_config($config)->{mapping_limit}, 1, 'one mapping by default');
for my $limit (1 .. 3) {
    my $file = File::Temp->new();
    print {$file} "mapping_limit = $limit\n", $source;
    close $file;
    is(read_mboot_config($file->filename)->{mapping_limit}, $limit, "mapping limit $limit");
}
for my $bad (0, 4, -1, 'true', '"2"', '02') {
    rejects("mapping_limit = $bad\n$source", qr/mapping_limit must be/);
}
rejects($source . "\nmapping_limit = 3\n", qr/mapping_limit must be/);
rejects("mapping_limit = 2\n" . ($source =~ s/port_a = 11/port_a = 19/r), qr/multiple mappings require/);

my $recovery = qq{recovery = "mapping-result-unavailable\@2"\n};
my $multiple = File::Temp->new();
print {$multiple} "mapping_limit = 3\n$recovery$source";
close $multiple;
is(read_mboot_config($multiple->filename)->{mapping_limit}, 3, 'multiple mappings with recovery');
open my $signed_input, '<', "$FindBin::Bin/../config/qemu-ea-modules.toml" or die "$!\n";
my $signed_source = do { local $/; <$signed_input> };
close $signed_input;

my $transfer = qq{memory_transfer = "system-to-ipm-once"\n};
is(read_mboot_config($config)->{memory_transfer}, '', 'transfer disabled by default');
my $transfer_profile = File::Temp->new();
print {$transfer_profile} $transfer, $signed_source;
close $transfer_profile;
is(read_mboot_config($transfer_profile->filename)->{memory_transfer}, 'system-to-ipm-once',
    'one transfer to the IPM with a signed module');
my $allocation_path = "$FindBin::Bin/../config/qemu-system-allocate.toml";
is(read_mboot_config($allocation_path)->{memory_allocate}, 'system-exclusive-once', 'exclusive System allocation');
open my $allocation_input, '<', $allocation_path or die "$allocation_path: $!\n";
my $allocation = do { local $/; <$allocation_input> };
close $allocation_input;
rejects($transfer . $allocation, qr/exclusive System channel/);
rejects("mapping_limit = 2\n" . $allocation, qr/dedicated signed IPM window/);
rejects(qq{mnu_queries = "::ipm::Queries::count"\n} . $allocation, qr/exclusive System channel/);
rejects($allocation =~ s/system-exclusive-once/system-to-ipm-once/r, qr/memory_allocate must be/);

my $process_path = "$FindBin::Bin/../config/qemu-system-process.toml";
my $process = read_mboot_config($process_path);
is($process->{thread_create}, 3, 'signed initial thread');
open my $app, '<', $process_path or die "$process_path: $!\n";
my $profile = do { local $/; <$app> };
close $app;
rejects($profile =~ s/^thread_create = 3\n//mr, qr/first thread must name/);
rejects($profile =~ s/thread_create = 3/thread_create = 4/r, qr/must name application/);
rejects($profile =~ s/autostart = false/autostart = true/r, qr/initially stopped application/);

my $controlled = read_mboot_config("$FindBin::Bin/../config/qemu-system-process-control.toml");
is($process->{process_control}, 0, 'no implicit stop permission');
is($controlled->{process_control}, 3, 'control follows the signed application');
rejects("process_control = 4\n" . $profile, qr/must name application/);
rejects("process_control = 3\n" . $source, qr/control requires the created application/);

my $ipc_path = "$FindBin::Bin/../config/qemu-system-process-ipc.toml";
my $ipc = read_mboot_config($ipc_path);
is($ipc->{application_messages}, 1, 'one message');
is($ipc->{application_bytes}, 8, 'eight bytes');
open my $ipc_file, '<', $ipc_path or die "$ipc_path: $!\n";
my $ipc_text = do { local $/; <$ipc_file> };
close $ipc_file;
rejects($ipc_text =~ s/^application_bytes = 8\n//mr, qr/requires control and both budgets/);
rejects($ipc_text =~ s/^process_control = 3\n//mr, qr/requires control and both budgets/);
rejects($ipc_text =~ s/application_messages = 1/application_messages = 256/r, qr/between 1 and 255/);
rejects($ipc_text =~ s/domain_a = 3/domain_a = 1/r, qr/incorrect IPM peer/);

my $linux_path = "$FindBin::Bin/../config/qemu-linux-application.toml";
open my $linux_file, '<', $linux_path or die "$linux_path: $!\n";
my $linux_app = do { local $/; <$linux_file> };
close $linux_file;
ok(read_mboot_config($linux_path)->{process_control}, 'Linux application with IPM control');
rejects($linux_app =~ s/pci=off/pci=on/r, qr/invalid protected Linux PVH/);
rejects($linux_app =~ s/memory_mib = 256/memory_mib = 255/r, qr/invalid protected Linux PVH/);
rejects($linux_app =~ s/autostart = false/autostart = true/r, qr/initially stopped/);
rejects($linux_app =~ s/application_messages = 1/application_messages = 0/r, qr/invalid protected Linux PVH|between 1 and 255/);

my $application_share = qq{application_share = "application-to-system-readonly-once"\n};
rejects($application_share . $ipc_text, qr/dedicated channels and control/);
rejects($application_share . $profile, qr/dedicated channels and control/);
rejects("application_share = true\n" . $profile, qr/fixed read-only contract/);
rejects(qq{application_share = "system-to-application"\n} . $profile, qr/fixed read-only contract/);

my $dual_path = "$FindBin::Bin/../config/qemu-system-process-dual.toml";
my $dual = read_mboot_config($dual_path);
is($dual->{application_channels}, 'separate', 'signed application channels are separate');
open my $dual_file, '<', $dual_path or die "$dual_path: $!";
my $dual_text = do { local $/; <$dual_file> };
close $dual_file;
rejects($dual_text =~ s/^application_channels = .*\n//mr, qr/dedicated channels and control/);
rejects($dual_text =~ s/^application_share = .*\n//mr, qr/require both application contracts/);
rejects($dual_text =~ s/^application_bytes = 8\n//mr, qr/requires control and both budgets/);
rejects($dual_text =~ s/domain_a = 3\nport_a = 32/domain_a = 1\nport_a = 32/r, qr/incorrect IPM peer/);
rejects($dual_text =~ s/port_b = 31/port_b = 37/r, qr/missing IPM/);

my $shared_path = "$FindBin::Bin/../config/qemu-system-process-share.toml";
my $shared = read_mboot_config($shared_path);
open my $shared_file, '<', $shared_path or die "$shared_path: $!\n";
my $shared_profile = do { local $/; <$shared_file> };
close $shared_file;
is($shared->{application_share}, 'application-to-system-readonly-once', 'one fixed application region');
is($shared->{application_messages}, 0, 'sharing does not enable messages');
is($shared->{application_bytes}, 0, 'sharing has no IPC budget');
rejects($shared_profile =~ s/domain_a = 3/domain_a = 1/r, qr/incorrect IPM peer/);
rejects($shared_profile =~ s/port_a = 12/port_a = 13/r, qr/incorrect peer port/);
rejects($shared_profile =~ s/port_b = 12/port_b = 13/r, qr/missing IPM receive channel/);

my $system_path = "$FindBin::Bin/../config/qemu-system-transfer.toml";
my $system_transfer = read_mboot_config($system_path);
is($system_transfer->{memory_transfer}, 'system-to-ipm-once', 'System transfer contract');
is_deeply($system_transfer->{channels}, [{ domain_a => 1, port_a => 11, domain_b => 4, port_b => 11 }],
    'only the System memory channel is present');
open my $system_input, '<', $system_path or die "$system_path: $!\n";
my $system_text = do { local $/; <$system_input> };
close $system_input;
rejects(qq{mnu_queries = "::ipm::Queries::count"\n} . $system_text, qr/unexpected protected System topology/);
$system_text =~ s/^memory_transfer = .*\n//m or die "missing transfer contract";
rejects($system_text, qr/unexpected protected System topology/);
rejects($transfer . $source, qr/dedicated signed IPM window/);
rejects($transfer . "mapping_limit = 2\n" . $signed_source, qr/dedicated signed IPM window/);
rejects($transfer . $recovery . $signed_source, qr/dedicated signed IPM window/);
rejects("memory_transfer = true\n" . $signed_source, qr/memory_transfer must be/);
rejects($signed_source . "\n" . $transfer, qr/memory_transfer must be/);

my $signed_profile = File::Temp->new();
print {$signed_profile} $recovery, $signed_source;
close $signed_profile;
my $signed = read_mboot_config($signed_profile->filename);
is($signed->{domains}[-1]{image}, 'recovery', 'recovery can use signed IPM rules');
rejects($recovery . ($signed_source =~ s/IPM\.EAM/OTHER.EAM/r), qr/invalid IPM boot module/);

my $recovery_profile = File::Temp->new();
print {$recovery_profile} $recovery, $source;
close $recovery_profile;
my $fixed = read_mboot_config($recovery_profile->filename);
is($fixed->{domains}[-1]{capabilities}, 0, 'recovery has no device rights');
is_deeply($fixed->{channels}[-1], {domain_a => 6, port_a => 18, domain_b => 4, port_b => 18},
    'only the recovery VM can request a restart');
for my $invalid ('mapping-result-unavailable@1', 'revoked@2', '*@2') {
    rejects(qq{recovery = "$invalid"\n} . $source, qr/unsupported recovery contract/);
}
my $foreign = "\n[[channels]]\ndomain_a = 1\nport_a = 18\ndomain_b = 4\nport_b = 18\n";
rejects($source . $foreign, qr/reserved IPM recovery port/);
$foreign =~ s/domain_b = 4/domain_b = 6/;
rejects($recovery . $source . $foreign, qr/unsupported recovery contract/);

open my $query_source, '<', "$FindBin::Bin/../config/qemu-system.toml" or die "$!\n";
my $system = do { local $/; <$query_source> };
close $query_source;

my $queries = qq{mnu_queries = "::ipm::Queries::limit,::ipm::Queries::count"\n};
rejects($queries . $system, qr/require protected IPM modules/);
$system =~ s/image = "ipm"/image = "ipm"\ninitramfs = "eam"\ninitramfs_path = '\\EFI\\MBOOT\\IPM.EAM'/;
my $profile = File::Temp->new();
print {$profile} $queries, $system;
close $profile;
my $parsed = read_mboot_config($profile->filename);
is($parsed->{mnu_queries}, '::ipm::Queries::count;::ipm::Queries::limit', 'exact sorted query names');
is_deeply($parsed->{channels}, [{domain_a => 1, port_a => 17, domain_b => 4, port_b => 17}],
    'queries do not enable memory channels');
for my $invalid ('::ipm::*', '::other::count', '::ipm::a,::ipm::a', '::ipm::a,', '::ipm::a;::ipm::b') {
    rejects(qq{mnu_queries = "$invalid"\n} . $system, qr/invalid or duplicate mnu query/);
}

my $objects = qq{external_objects = "::contract::Item\@32=0,::contract::Counter\@95=18446744073709551615"\n};
my $seeded = File::Temp->new();
print {$seeded} $objects, $system;
close $seeded;
my $startup = read_mboot_config($seeded->filename);
is($startup->{external_objects}, '::contract::Item@32=0;::contract::Counter@95=18446744073709551615',
    'external state keeps the full unsigned range');
is_deeply($startup->{channels}, [], 'initial state grants no communication channel');
rejects($objects . $source, qr/require protected IPM modules/);
rejects($system . "\n" . $objects, qr/external_objects must be a root/);
rejects($objects . qq{mnu_effects = "::ipm::Ops::set\@32"\n} . $system, qr/read-only/);
rejects($objects . qq{repair_effect = "::ipm::Ops::set\@95"\n} . $system, qr/read-only/);
for my $bad ('', '::contract::Item@31=0', '::contract::Item@96=0', '::contract::Item@32=01',
             '::contract::Item@32=18446744073709551616', '::contract::Item@32=-1', '::ea::A@32=1',
             '::ipm::A@32=1', '::a::B@32=1,::a::C@32=1', '::a::B@33=1,::a::C@32=1') {
    rejects(qq{external_objects = "$bad"\n} . $system, qr/invalid external/);
}

my $repair = qq{repair_effect = "::ipm::Ops::set\@32+33"\n};
my $repair_file = File::Temp->new();
print {$repair_file} $repair, $system;
close $repair_file;
my $reserved = read_mboot_config($repair_file->filename);
is($reserved->{repair_effect}, '::ipm::Ops::set@32+33', 'fixed logical repair targets');
is_deeply($reserved->{channels}, [], 'repair reservation grants no communication channel');
rejects($repair . $source, qr/require protected IPM modules/);
rejects($repair . qq{mnu_effects = "::ipm::Ops::set\@34"\n} . $system, qr/duplicate repair effect/);
rejects($repair . qq{mnu_queries = "::ipm::Ops::set"\n} . $system, qr/duplicate repair effect/);
rejects($system . "\n" . $repair, qr/repair_effect must be a root/);
for my $bad ('::ipm::Ops::set@32+32', '::ipm::Ops::set@96', '::ipm::Ops::set@32,::ipm::Ops::add@33') {
    rejects(qq{repair_effect = "$bad"\n} . $system, qr/invalid .*effect/);
}

my $notice = qq{recovery = "logical-stop-notice"\n};
my $change = qq{mnu_effects = "::ipm::Ops::add\@32"\n};
my $args = qq{repair_arguments = "820108"\n};
my $operations = $queries . $change . $repair . $signed_source;
my $pinned = File::Temp->new();
print {$pinned} $args, $operations;
close $pinned;
my $binding = read_mboot_config($pinned->filename);
is($binding->{repair_arguments}, '820108', 'repair arguments are bound to the IPM image');
ok(!exists $binding->{recovery}, 'arguments alone grant no recovery channel');
rejects($args . $queries . $change . $signed_source, qr/invalid repair arguments/);
rejects($args . $repair . $signed_source, qr/invalid repair arguments/);
rejects($operations . "\n" . $args, qr/repair_arguments must be a root/);
for my $invalid ('', '1', '001', '8a 01', 'zz', '00' x 1025) {
    rejects(qq{repair_arguments = "$invalid"\n} . $operations, qr/invalid repair arguments/);
}

my $logical = File::Temp->new();
print {$logical} $notice, $queries, $change, $repair, $signed_source;
close $logical;
my $notification = read_mboot_config($logical->filename);
is_deeply($notification->{channels}[-1], {domain_a => 6, port_a => 19, domain_b => 4, port_b => 19},
    'only the dedicated guest receives logical stop notices');
is($notification->{domains}[-1]{capabilities}, 0, 'logical notices confer no device rights');
is(scalar(grep { $_->{port_b} == 18 } @{$notification->{channels}}), 0, 'no memory recovery channel');
for my $missing ($queries . $change, $queries . $repair, $change . $repair) {
    rejects($notice . $missing . $signed_source, qr/unsupported recovery contract/);
}
rejects($notice . $queries . $change . $repair . $system, qr/unsupported recovery contract/);
rejects($signed_source . ($foreign =~ s/domain_b = 6/domain_b = 4/r =~ s/18/19/gr), qr/reserved IPM recovery port/);

my $effect = File::Temp->new();
print {$effect} qq{mnu_effects = "::ipm::Ops::set\@32+95,::ipm::Ops::add\@32"\n}, $system;
close $effect;
my $bound = read_mboot_config($effect->filename);
is($bound->{mnu_effects}, '::ipm::Ops::add@32;::ipm::Ops::set@32+95', 'exact logical targets');
is($bound->{mnu_queries}, '', 'no implicit query grant');
is_deeply($bound->{channels}, $parsed->{channels}, 'no additional memory or device channel');
for my $bad ('::ipm::Ops::add@32+32', '::ipm::Ops::add@33+32', '::ipm::Ops::add@32+96',
             '::ipm::Ops::add@32+', '::ipm::Ops::add@32+*', '::ipm::Ops::add', '::ipm::Ops::add@31', '::ipm::Ops::add@96', '::ipm::Ops::*@32',
             '::ipm::Ops::add@32,::ipm::Ops::add@33', '::ipm::Queries::count@32', '::other::set@32') {
    rejects(qq{mnu_effects = "$bad"\n} . $queries . $system, qr/invalid or duplicate mnu effect/);
}

rejects($source =~ s/protected = true/protected = false/r, qr/protected boot requires/);
rejects($source =~ s/\[\[domains\]\]\nid = 4.*//sr, qr/protected boot requires/);
rejects($source =~ s/image = "ipm"/image = "bootstrap"/r, qr/invalid IPM identity/);
rejects($source =~ s/image = "ipm"/image = "ipm"\ninitramfs = "eam"/r, qr/invalid IPM boot module/);
rejects($source =~ s/id = 1\n/id = 2\n/r, qr/unknown Domain/);
rejects($source =~ s/domain_a = 1/domain_a = 3/r, qr/incorrect IPM peer/);
rejects($source =~ s/port_b = 12/port_b = 14/r, qr/missing IPM receive channel/);
rejects($source . "\n[[devices]]\n", qr/direct device assignment/);

open my $block, '<', "$FindBin::Bin/../config/qemu-protected-block.toml" or die "$!\n";
my $disk = do { local $/; <$block> };
close $block;

ok(read_mboot_config("$FindBin::Bin/../config/qemu-protected-block.toml")->{protected}, 'isolated block adapter');

my $display_path = "$FindBin::Bin/../config/qemu-system-display.toml";
my $display = read_mboot_config($display_path);
is($display->{devices}[1]{kind}, 'display', 'dedicated display owner');
is($display->{domains}[3]{capabilities}, 0, 'display VM has no legacy capabilities');
open my $display_input, '<', $display_path or die "$display_path: $!\n";
my $display_config = do { local $/; <$display_input> };
close $display_input;
rejects($display_config =~ s/requester = 0x28/requester = 0x18/r, qr/invalid protected display/);
rejects($display_config =~ s/mmio_bytes = 16384/mmio_bytes = 4097/r, qr/invalid PCI window/);
rejects($display_config =~ s/mmio_offset = 0/mmio_offset = 249856/r, qr/invalid PCI window/);
rejects($display_config =~ s/bar = 4/bar = 6/r, qr/invalid PCI window/);
rejects($display_config =~ s/group = 3/group = 1/r, qr/invalid PCI window/);
rejects($display_config =~ s/interrupts = 2/interrupts = 0/r, qr/invalid PCI window/);
rejects($display_config =~ s/domain = 5/domain = 1/r, qr/invalid protected display/);

my $msi = $display_config =~ s/interrupts = 2/interrupt_mode = "msi"\ninterrupts = 1/r;
my $single = File::Temp->new();
print {$single} $msi;
close $single;
is(read_mboot_config($single->filename)->{devices}[1]{interrupt_mode}, 'msi', 'single MSI');
rejects($msi =~ s/interrupts = 1/interrupts = 2/r, qr/invalid PCI interrupt mode/);
rejects($msi =~ s/"msi"/"auto"/r, qr/invalid PCI interrupt mode/);

my $layout = '0:32:uc:registers:0:4096,2:64:uc:buffer:4096:8192';
my $multi = $display_config =~ s/bar = 4\nmmio_offset = 0\nmmio_bytes = 16384/bar_windows = "$layout"/r;
my $windows = File::Temp->new();
print {$windows} $multi;
close $windows;
is(read_mboot_config($windows->filename)->{devices}[1]{bar_windows}, $layout, 'mixed BAR widths');
rejects($multi =~ s/2:64/0:64/r, qr/overlapping BAR/);
rejects($multi =~ s/0:32/1:64/r, qr/overlapping BAR/);
rejects($multi =~ s/:uc:/:wb:/r, qr/invalid BAR/);
rejects($multi =~ s/4096:8192/4294963200:8192/r, qr/invalid BAR/);
rejects($multi =~ s/8192/262144/r, qr/invalid BAR/);
rejects($multi =~ s/bar_windows/bar = 0\nbar_windows/r, qr/ambiguous PCI/);

my $input_path = "$FindBin::Bin/../config/qemu-system-input.toml";
my $input_profile = read_mboot_config($input_path);
is($input_profile->{devices}[2]{kind}, 'usb', 'dedicated input controller');
is($input_profile->{domains}[4]{capabilities}, 0, 'input VM has no legacy capabilities');
open my $input_file, '<', $input_path or die "$input_path: $!\n";
my $input_config = do { local $/; <$input_file> };
close $input_file;

my $mixed = $input_config =~ s/(id = 6\nrole = "driver"\nmemory_mib = )512/${1}384/r;
my $mixed_file = File::Temp->new();
print {$mixed_file} $mixed;
close $mixed_file;
my $sizes = read_mboot_config($mixed_file->filename)->{domains};
is_deeply([map { $_->{memory_mib} } @$sizes[3, 4]], [512, 384], 'independent driver memory');
rejects($mixed =~ s/memory_mib = 384/memory_mib = 383/r, qr/invalid protected usb/);
rejects($mixed =~ s/memory_mib = 384/memory_mib = 38/r, qr/invalid protected usb/);

# The live profile cannot inherit the display or storage VM.
my $hid_path = "$FindBin::Bin/../config/x86_64-hardware-input.toml";
my $live = read_mboot_config($hid_path);
open my $hid_file, '<', $hid_path or die "$hid_path: $!\n";
my $hid = do { local $/; <$hid_file> };
close $hid_file;
is($live->{version}, 10, 'isolated input live profile');
is($live->{devices}[0]{requester}, 'auto', 'discover isolated xHCI');
rejects($hid =~ s/bar = 0/bar = 1/r, qr/invalid PCI window/);
rejects($hid =~ s/262144/266240/r, qr/invalid PCI window/);
rejects($hid . "input_slots = 240\n", qr/invalid protected usb/);
# Preserve the original fixed ABI fixtures.
$hid =~ s/requester = "auto"/input_slots = 0x7ffffff0\ninput_msi_bytes = "16384,65536"\nrequester = 0x38/;
$hid =~ s/262144/12288/;
rejects($hid =~ s/16384,65536/16384,16384/r, qr/invalid input MSI size/);
rejects($hid =~ s/16384,65536/4096,524288/r, qr/invalid input MSI size/);
my $fixed = $hid =~ s/^input_msi_bytes = .*\n//mr;
my $physical = $fixed =~ s/input_slots = 0x7ffffff0/placement = "physical"\nvendor_id = 0x1234\ndevice_id = 0x5678/r;
$physical =~ s/requester = 0x38/requester = 0x023b/;
my $physical_file = File::Temp->new();
print {$physical_file} $physical;
close $physical_file;
is(read_mboot_config($physical_file->filename)->{devices}[0]{requester}, 0x023b, 'physical 02:07.3');
rejects($physical =~ s/device_id = 0x5678//r, qr/invalid protected usb/);
rejects($physical =~ s/vendor_id = 0x1234/vendor_id = 0xffff/r, qr/invalid protected usb/);
rejects($physical =~ s/placement = "physical"//r, qr/invalid protected usb/);
rejects($physical . "input_slots = 0x7ffffff0\n", qr/invalid protected usb/);
rejects($hid =~ s/requester = 0x38/requester = 0x023b/r, qr/invalid protected usb/);

rejects($hid =~ s/input_slots = 0x7ffffff0/input_slots = 0x7ffffff1/r, qr/invalid live input slots/);
rejects($hid =~ s/input_slots = 0x7ffffff0/input_slots = 0x100/r, qr/invalid live input slots/);
ok($live->{protected}, 'hardware input requires IPM');
is(scalar @{$live->{channels}}, 0, 'no client channel on live input media');
is_deeply([map { $_->{id} } @{$live->{domains}}], [1, 4, 6], 'live input owners');
is_deeply([map { $_->{kind} } @{$live->{devices}}], ['usb'], 'no storage or GPU');
rejects($hid =~ s/kind = "usb"/kind = "block"/r, qr/invalid protected usb/);
rejects($hid =~ s/domain = 6/domain = 1/r, qr/invalid protected usb/);
rejects($hid =~ s/group = 5/group = 3/r, qr/invalid PCI window/);
rejects($hid =~ s/isolated-passthrough/raw/r, qr/invalid protected usb/);
rejects($hid =~ s/mboot.isolated_pci=1/mboot.isolated_pci=0/r, qr/invalid protected mDriver/);

# 外部型の初期化だけでは機器構成と通信経路を増やさない。
my $with_modules = $input_config =~ s/image = "ipm"/image = "ipm"\ninitramfs = "eam"\ninitramfs_path = '\\EFI\\MBOOT\\IPM.EAM'/r;
rejects($objects . $input_config, qr/require protected IPM modules/);
rejects($queries . $objects . $with_modules, qr/require protected IPM modules/);
rejects(qq{mnu_effects = "::ipm::Ops::set\@33"\n} . $objects . $with_modules, qr/require protected IPM modules/);
rejects(qq{repair_effect = "::ipm::Ops::set\@33"\n} . $objects . $with_modules, qr/require protected IPM modules/);
my $desktop_file = File::Temp->new();
print {$desktop_file} $objects, $with_modules;
close $desktop_file;
my $desktop = read_mboot_config($desktop_file->filename);
is_deeply($desktop->{devices}, $input_profile->{devices}, 'external state preserves the three device assignments');
is_deeply($desktop->{channels}, [], 'no operation channel on the desktop');
is($desktop->{external_objects}, $startup->{external_objects}, 'same external state on the desktop');

# 直接割り当ては隔離契約のある方式に限る。表示が正しくても入力だけの無制限な割り当ては拒否する。
rejects($display_config =~ s/"isolated-passthrough"/"raw"/r, qr/invalid protected display/);
rejects($input_config =~ s/"isolated-passthrough"(?=[^\[]*kind = "usb")/"raw"/r, qr/invalid protected usb/);

rejects($input_config =~ s/requester = 0x38/requester = 0x28/r, qr/invalid protected usb/);
rejects($input_config =~ s/requester = 0x38/requester = 0x18/r, qr/invalid protected usb/);
rejects($input_config =~ s/group = 5/group = 3/r, qr/invalid PCI window/);
rejects($input_config =~ s/domain = 6/domain = 5/r, qr/invalid protected usb/);
rejects($input_config =~ s/kind = "usb"/kind = "display"/r, qr/invalid protected usb/);
rejects($input_config =~ s/version = 9/version = 8/r, qr/invalid protected/);

my $data_path = "$FindBin::Bin/../config/qemu-system-data.toml";
my $volume = read_mboot_config($data_path);
is(scalar @{$volume->{domains}}, 3, 'System, IPM and the Data adapter');
is(scalar @{$volume->{channels}}, 0, 'no direct data channel');
is($volume->{devices}[0]{writable}, 1, 'dedicated writable Data disk');
open my $data_input, '<', $data_path or die "$data_path: $!\n";
my $data_config = do { local $/; <$data_input> };
close $data_input;

{
    my $hash = 'ab' x 32;
    my $regions = "0:512:$hash,512:4096:$hash,134217727:1:$hash";
    my $setting = qq{data_metadata = "$regions"\n};
    my $file = File::Temp->new();
    print {$file} $setting, $data_config;
    close $file;
    my $body = data_policy_body(read_mboot_config($file->filename));
    is($body, "mBoot-Data-Metadata-1\0" . pack("V3", 0x18, 2, 262144) .
       pack("V2H*", 0, 512, $hash) . pack("V2H*", 512, 4096, $hash) .
       pack("V2H*", 134217727, 1, $hash), 'Data metadata signature body');
    is(data_policy_body($volume), '', 'no implicit metadata ranges');

    my $directory = qq{data_directory = "3:20:create,unlink:61"\n};
    my $named = File::Temp->new();
    print {$named} $directory, $setting, $data_config;
    close $named;
    my $expected = $body;
    $expected =~ s/Metadata-1/Metadata-2/;
    is(data_policy_body(read_mboot_config($named->filename)),
       $expected . pack("V3CCv", 1, 3, 20, 3, 0x61, 14), 'signed System directory operations');
    my $reserved = qq{data_directory = "3:20:create,unlink:61:reserved"\n};
    my $layout = join(',', '1028:4:' . sha256_hex(pack('V', 32767)), '1048:4:' . sha256_hex(pack('V', 2)),
        '1080:2:' . sha256_hex(pack('v', 0xef53)), '1360:4:' . sha256_hex(pack('V', 0)));
    my $fixed = data_policy_body({%$volume, data_directory => '3:20:create,unlink:61:reserved',
                                  data_metadata => $layout});
    like($fixed, qr/^mBoot-Data-Metadata-3\0/, 'reserved directory has a distinct signature domain');
    is(substr($fixed, -16), pack("V3CCv", 1, 3, 20, 0x83, 0x61, 14), 'reservation is signed');
    my $extent = '3:20:create,bind:61:reserved';
    my $short = $layout;
    substr($short, 7, 64) = sha256_hex(pack('V', 32766));
    my $content = data_policy_body({%$volume, data_directory => '3:20:create,bind,write,read:61:reserved',
                                    data_metadata => $short});
    like($content, qr/^mBoot-Data-Metadata-5\0/, 'content rights require a distinct signature');
    is(substr($content, -16), pack("V3CCv", 1, 3, 20, 0xf1, 0x61, 14), 'one write and read');
    my $bound = data_policy_body({%$volume, data_directory => $extent, data_metadata => $short});
    like($bound, qr/^mBoot-Data-Metadata-4\0/, 'binding requires its own signature domain');
    is(substr($bound, -16), pack("V3CCv", 1, 3, 20, 0xc1, 0x61, 14), 'exact binding rights');
    rejects(qq{data_directory = "$extent"\ndata_metadata = "$layout"\n} . $data_config,
            qr/missing signed Data directory layout/);
    rejects(qq{data_directory = "3:20:create,bind:61"\ndata_metadata = "$short"\n} . $data_config,
            qr/bind requires reserved Data extent/);
    rejects(qq{data_directory = "$extent"\ndata_metadata = "$short,134209536:1:$hash"\n} . $data_config,
            qr/overlaps reserved directory/);

    rejects($reserved . $setting . $data_config, qr/overlaps reserved directory/);
    rejects($reserved . qq{data_metadata = "0:1:$hash"\n} . $data_config, qr/missing signed Data directory layout/);

    rejects($directory . $data_config, qr/requires signed Data metadata/);
    rejects($setting . $data_config . "\n$directory", qr/data_directory must be/);
    for my $bad ('3:3:create:61', '3:20:create:00', '3:20:unlink:2e2e', '3:20:create:2f',
                 '3:20:write:61', '0:20:create:61', '3:20:create:', '3:20:create:' . ('61' x 256)) {
        rejects(qq{data_directory = "$bad"\n$setting$data_config}, qr/invalid Data directory/);
    }

    my $masked = {%$volume, data_metadata => "12:1:${hash}:81"};
    is(data_policy_body($masked), "mBoot-Data-Metadata-1\0" . pack("V3", 0x18, 2, 262144) .
       pack("V2H*", 12, 0x81000001, $hash), 'allocation mask is signed');

    rejects($setting . $source, qr/requires a protected Data volume/);
    rejects($data_config . "\n$setting", qr/data_metadata must be/);
    rejects($setting . $setting . $data_config, qr/duplicate key/);
    rejects("data_metadata = true\n$data_config", qr/data_metadata must be/);
    for my $bad ("0:1:${hash}:00", "0:2:${hash}:01", "0:1:${hash}:fff",
                 '', "0:0:$hash", "01:1:$hash", "1:4096:$hash", "134217727:2:$hash",
                 "0:1:$hash,", "0:1:$hash$hash", "1:4:$hash,4:1:$hash", "2:1:$hash,0:1:$hash",
                 join(',', map { "$_:1:$hash" } 0 .. 95)) {
        rejects(qq{data_metadata = "$bad"\n$data_config}, qr/invalid Data metadata/);
    }
}

rejects($data_config =~ s/requester = 0x18/requester = 0x20/r, qr/direct device assignment/);
rejects($data_config =~ s/profile = "mediated"\n//r, qr/direct device assignment/);
rejects($data_config =~ s/writable = true/read_only = true/r, qr/direct device assignment/);

my $mediated = read_mboot_config("$FindBin::Bin/../config/qemu-protected-block.toml");
is($mediated->{devices}[0]{profile}, 'mediated', 'explicit adapter profile');

my $implicit = File::Temp->new();
print {$implicit} $disk =~ s/profile = "mediated"\n//r;
close $implicit;
ok(read_mboot_config($implicit->filename)->{protected}, 'legacy adapter profile');

rejects($disk =~ s/"mediated"/"isolated-passthrough"/r, qr/unsupported in version 6/);
rejects($disk =~ s/"mediated"/"raw"/r, qr/unknown device profile/);
rejects($disk =~ s/profile =/profiel =/r, qr/unknown device key/);

rejects($disk =~ s/image = "block-adapter"/image = "mdriver"/r, qr/unprivileged driver role/);
rejects($disk =~ s/requester = 0x18/requester = 0x20/r, qr/direct device assignment/);
rejects($disk =~ s/ephemeral = true/ephemeral = false/r, qr/direct device assignment/);
rejects($disk =~ s/domain_b = 5/domain_b = 3/r, qr/missing block data channel/);
rejects($disk =~ s/domain_a = 5/domain_a = 3/r, qr/incorrect IPM peer/);

rejects($disk =~ s/role = "driver"/role = "hardware"/r, qr/unprivileged driver role/);

for my $name (qw(intel-storage-probe qemu-mdriver qemu-mdriver-inspection)) {
    eval { read_mboot_config("$FindBin::Bin/../config/$name.toml") };
    like($@, qr/unprivileged driver role/, "$name cannot assign hardware to Linux");
}

for my $name (qw(x86_64-hardware qemu-system)) {
    my $profile = read_mboot_config("$FindBin::Bin/../config/$name.toml");
    ok($profile->{protected}, "$name requires IPM");
    is_deeply([map { $_->{role} } @{$profile->{domains}}], [qw(system ipm)], "$name domains");
    is(scalar @{$profile->{devices}}, 0, "$name has no devices");
    is(scalar @{$profile->{channels}}, 0, "$name has no channels");
}
rejects($disk =~ s/role = "driver"\nmemory_mib = 512\nvcpus = 1\ncapabilities = 0/role = "driver"\nmemory_mib = 512\nvcpus = 1\ncapabilities = 3/r, qr/invalid protected mDriver/);
rejects($disk =~ s/mboot\.protected_block=1/mboot.protected_block=0/r, qr/invalid protected mDriver/);
rejects($disk =~ s/initramfs = "mdriver"/initramfs = "other"/r, qr/invalid protected mDriver/);

rejects($disk =~ s/pci=off/pci=on/r, qr/invalid protected mDriver/);
rejects($disk =~ s/pci=off/pci=off pci=on/r, qr/invalid protected mDriver/);
rejects($disk =~ s/mboot\.protected_block=1/-- mboot.protected_block=1/r, qr/invalid protected mDriver/);
rejects($disk =~ s/mboot\.protected_block=1/mboot.protected_block=1 mboot.protected-block=0/r, qr/invalid protected mDriver/);

my $storage_path = "$FindBin::Bin/../config/qemu-system-storage.toml";
my $storage = read_mboot_config($storage_path);
is_deeply([map { $_->{role} } @{$storage->{domains}}], [qw(system ipm driver hardware)],
    'System boot with isolated storage');
is(scalar @{$storage->{channels}}, 3, 'only block control and data channels');
is($storage->{devices}[0]{domain}, 2, 'only adapter owns the device');
open my $desktop, '<', $storage_path or die "$!\n";
my $media = do { local $/; <$desktop> };
close $desktop;
rejects($media . "\n[[channels]]\ndomain_a = 1\nport_a = 11\ndomain_b = 4\nport_b = 11\n",
    qr/unexpected protected System topology/);
rejects($media =~ s/domain_b = 5/domain_b = 1/r, qr/missing block data channel/);

for my $domain (2, 5) {
    my $extra = "\n[[channels]]\ndomain_a = 3\nport_a = 17\ndomain_b = $domain\nport_b = 17\n";
    rejects($disk . $extra, qr/unexpected protected device channel/);
}

my $direct_path = "$FindBin::Bin/../config/qemu-isolated-nvme.toml";
my $direct = read_mboot_config($direct_path);
is_deeply([map { $_->{role} } @{$direct->{domains}}], [qw(system ipm driver)],
    'isolated NVMe keeps the driver unprivileged');
is($direct->{devices}[0]{domain}, 5, 'exclusive driver owner');
open my $nvme, '<', $direct_path or die "$!\n";
my $isolated = do { local $/; <$nvme> };
close $nvme;
rejects($isolated =~ s/(role = "driver"\s+memory_mib = )512/${1}256/r, qr/invalid isolated/);
rejects($isolated =~ s/profile = "isolated-passthrough"/profile = "mediated"/r, qr/invalid isolated/);
rejects($isolated =~ s/profile = "isolated-passthrough"/profile = "raw"/r, qr/invalid isolated/);
rejects($isolated =~ s/domain = 5/domain = 1/r, qr/invalid isolated/);
rejects($isolated =~ s/ephemeral = true/writable = true/r, qr/invalid isolated/);
rejects($isolated =~ s/requester = 0x18/requester = "auto"/r, qr/invalid isolated/);
for my $requester (qw(0x10 0x19 0xf8 0x118)) {
    rejects($isolated =~ s/requester = 0x18/requester = $requester/r, qr/invalid isolated/);
}
rejects($isolated =~ s/mboot.isolated_pci=1/mboot.protected_block=1/r, qr/invalid protected/);
rejects($isolated =~ s/capabilities = 0/capabilities = 3/r, qr/invalid isolated/);

my $pair_path = "$FindBin::Bin/../config/qemu-isolated-pair.toml";
my $pair_config = read_mboot_config($pair_path);
is_deeply([map { $_->{domain} } @{$pair_config->{devices}}], [5, 6],
    'one owner per isolated NVMe');
my $images_config = read_mboot_config("$FindBin::Bin/../config/qemu-isolated-pair-images.toml");
is_deeply([map { $_->{image} } @{$images_config->{domains}}],
    [qw(mochios-system ipm mdriver mdriver-alt)],
    'each isolated Driver VM has its own signed image');
open my $pair_input, '<', $pair_path or die "$!\n";
my $pair = do { local $/; <$pair_input> };
close $pair_input;
rejects($pair =~ s/requester = 0x28/requester = 0x18/r, qr/invalid isolated/);
rejects($pair =~ s/domain = 6/domain = 5/r, qr/invalid isolated/);
rejects($pair =~ s/domain = 6/domain = 7/r, qr/invalid isolated/);
rejects($pair =~ s/id = 6/id = 7/r, qr/invalid isolated/);

my $alternate = $pair;
$alternate =~ s/image = "mdriver"/image = "mdriver-usb"/
    or die "first driver image missing\n";
$alternate =~ s/initramfs = "mdriver"/initramfs = "mdriver-usb"/
    or die "first driver initramfs missing\n";
$alternate =~ s/MDRIVER\.ELF/USB.ELF/ or die "first driver image path missing\n";
$alternate =~ s/MDRIVER\.CPIO/USB.CPIO/ or die "first driver initramfs path missing\n";
my $alternate_file = File::Temp->new();
print {$alternate_file} $alternate;
close $alternate_file;
my $alternate_config = read_mboot_config($alternate_file->filename);
is_deeply([map { $_->{image} } @{$alternate_config->{domains}}],
    [qw(mochios-system ipm mdriver-usb mdriver)],
    'two Driver VMs may select different signed images');
rejects($alternate =~ s/initramfs = "mdriver-usb"/initramfs = "mdriver"/r,
    qr/invalid protected mDriver/);
rejects($alternate =~ s/image = "mdriver-usb"/image = "mdriver-USB"/r,
    qr/invalid protected mDriver/);
rejects($alternate =~ s/USB\.ELF/USB.CPIO/r,
    qr/invalid protected mDriver/);

done_testing();
