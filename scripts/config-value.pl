#!/usr/bin/env perl

use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use MbootConfig qw(read_mboot_config);

@ARGV == 2 or die "usage: $0 CONFIG KEY\n";
my ($file, $key) = @ARGV;
my $config = read_mboot_config($file);
if ($key eq 'external_objects' || $key eq 'mnu_queries' || $key eq 'mnu_effects' || $key eq 'repair_effect' || $key eq 'repair_arguments') {
    print(($config->{$key} // ''), "\n");
    exit 0;
}
if ($key eq 'domain_count') {
    print scalar(@{$config->{domains}}), "\n";
    exit 0;
}
if ($key eq 'display_slot') {
    ($config->{version} == 8 || $config->{version} == 9) or die "isolated display profile required\n";
    printf "0x%x\n", $config->{devices}[1]{requester} >> 3;
    exit 0;
}
if ($key eq 'input_slot') {
    ($config->{version} == 9 || $config->{version} == 10 || $config->{version} == 11) or die "isolated input profile required\n";
    my $rid = $config->{devices}[-1]{requester};
    # QEMU fixture placement only. The live manifest does not select this slot.
    printf "0x%x\n", $rid eq 'auto' ? 7 : ($rid >> 3);
    exit 0;
}
if ($key eq 'isolated_requester') {
    $config->{version} == 7 or die "isolated NVMe profile required\n";
    print $config->{devices}[0]{requester}, "\n";
    exit 0;
}
if ($key eq 'protected_data') {
    print(($config->{protected} && ($config->{version} == 6 ||  $config->{version} == 8 || $config->{version} == 9) && @{$config->{devices}}
        && $config->{devices}[0]{writable}) ? "1\n" : "0\n");
    exit 0;
}
if ($key eq 'protected_block') {
    print(($config->{protected} && $config->{version} == 6 && @{$config->{devices}}) ? "1\n" : "0\n");
    exit 0;
}
if ($key eq 'application_image') {
    my ($app) = grep { $_->{role} eq 'application' } @{$config->{domains}};
    print(($app ? $app->{image} : ''), "\n");
    exit 0;
}
if ($key eq 'system_image') {
    my ($system) = grep { $_->{role} eq 'system' } @{$config->{domains}};
    print "$system->{image}\n";
    exit 0;
}
if ($key eq 'hardware_bootstrap_id') {
    my @domains = grep {
        $_->{role} eq 'hardware' && $_->{image} eq 'hardware-bootstrap'
    } @{$config->{domains}};
    @domains <= 1 or die "multiple hardware-bootstrap Domains are unsupported\n";
    print(@domains ? $domains[0]->{id} : 0, "\n");
    exit 0;
}
exists $config->{$key} && ref($config->{$key}) eq ''
    or die "unknown scalar config key: $key\n";
print "$config->{$key}\n";
