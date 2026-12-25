#!/usr/bin/env perl

use strict;
use warnings;
use File::Temp;
use FindBin;
use lib $FindBin::Bin;
use MbootConfig qw(read_mboot_config);
use Test::More;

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

my $recovery = qq{recovery = "mapping-result-unavailable\@2"\n};
open my $signed_input, '<', "$FindBin::Bin/../config/qemu-ea-modules.toml" or die "$!\n";
my $signed_source = do { local $/; <$signed_input> };
close $signed_input;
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

for my $name (qw(intel-hardware qemu-system)) {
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
open my $pair_input, '<', $pair_path or die "$!\n";
my $pair = do { local $/; <$pair_input> };
close $pair_input;
rejects($pair =~ s/requester = 0x28/requester = 0x18/r, qr/invalid isolated/);
rejects($pair =~ s/domain = 6/domain = 5/r, qr/invalid isolated/);
rejects($pair =~ s/domain = 6/domain = 7/r, qr/invalid isolated/);
rejects($pair =~ s/id = 6/id = 7/r, qr/invalid isolated/);

done_testing();
