package MbootConfig;

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(read_mboot_config role_id);

sub read_mboot_config {
    my ($path) = @_;
    open my $fh, '<', $path or die "cannot read $path: $!\n";

    my %root;
    my @domains;
    my @channels;
    my @devices;
    my $current = \%root;
    my $line_number = 0;
    while (my $line = <$fh>) {
        ++$line_number;
        chomp $line;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '' || $line =~ /^#/;
        if ($line eq '[[domains]]') {
            push @domains, {};
            $current = $domains[-1];
            next;
        }
        if ($line eq '[[channels]]') {
            push @channels, {};
            $current = $channels[-1];
            next;
        }
        if ($line eq '[[devices]]') {
            push @devices, {};
            $current = $devices[-1];
            next;
        }
        $line =~ /^([a-z][a-z0-9_]*)\s*=\s*(.+)$/
            or die "$path:$line_number: invalid config line\n";
        my ($key, $raw) = ($1, $2);
        exists $current->{$key}
            and die "$path:$line_number: duplicate key $key\n";
        $current->{$key} = parse_value($raw, $path, $line_number);
    }
    close $fh or die "cannot close $path: $!\n";

    for my $key (qw(version toolchain disk_size_mib esp_size_mib disk_guid esp_guid)) {
        exists $root{$key} or die "$path: missing $key\n";
    }
    my $isolated = $root{version} == 7;
    $root{version} == 6 || $isolated or die "$path: unsupported version $root{version}\n";
    $root{disk_size_mib} > $root{esp_size_mib} + 2
        or die "$path: disk_size_mib must exceed esp_size_mib by at least 2 MiB\n";
    if (exists $root{payload_guid}) {
        $root{payload_guid} =~ /^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$/
            or die "$path: invalid payload_guid\n";
        $root{payload_guid} !~ /^0{8}-(?:0{4}-){3}0{12}$/
            or die "$path: payload_guid must not be zero\n";
    }
    @domains && @domains <= 8 or die "$path: domains must contain 1 to 8 entries\n";

    $root{protected} //= 0;
    $root{protected} =~ /^[01]$/ or die "$path: invalid protected flag\n";

    my %ids;
    my $system_domains = 0;
    my $ipm_domains = 0;
    for my $domain (@domains) {
        for my $key (qw(id role memory_mib vcpus capabilities format image path autostart required restart max_restarts)) {
            exists $domain->{$key} or die "$path: Domain is missing $key\n";
        }
        $domain->{id} > 0 && !$ids{$domain->{id}}++
            or die "$path: Domain IDs must be nonzero and unique\n";
        role_id($domain->{role});
        if ($domain->{role} eq 'ipm') {
            $domain->{id} == 4 && $domain->{image} eq 'ipm' && $domain->{path} eq '\EFI\MBOOT\IPM.ELF'
                or die "$path: invalid IPM identity or image\n";
            ++$ipm_domains == 1 && $domain->{required} && $domain->{restart} eq 'never'
                && $domain->{capabilities} == 0 && $domain->{format} eq 'native-elf'
                or die "$path: IPM must be unique, required, native and non-restartable without device rights\n";
        }
        ++$system_domains if $domain->{role} eq 'system';
        $domain->{memory_mib} > 0 && $domain->{memory_mib} <= 512
            or die "$path: Domain memory_mib range is 1 to 512\n";
        $domain->{vcpus} == 1
            or die "$path: current hypervisor supports one vCPU per Domain\n";
        $domain->{path} =~ m{^\\EFI\\MBOOT\\[A-Za-z0-9._-]+$}
            or die "$path: Domain path must stay below \\EFI\\MBOOT\n";
        $domain->{format} =~ /^(?:native-elf|linux-pvh)$/
            or die "$path: unsupported Domain image format\n";
        if ($domain->{role} eq 'driver') {
            $root{protected} && @devices && ($isolated || $domain->{id} == 5)
                && $domain->{required} && $domain->{restart} eq 'never'
                && $domain->{capabilities} == 0 && $domain->{format} eq 'linux-pvh'
                && $domain->{image} eq 'mdriver' && $domain->{path} eq '\EFI\MBOOT\MDRIVER.ELF'
                && ($domain->{initramfs} // '') eq 'mdriver'
                && ($domain->{initramfs_path} // '') eq '\EFI\MBOOT\MDRIVER.CPIO'
                && ($isolated
                    ? ($domain->{command_line} // '') eq 'rdinit=/init pci=off acpi=off maxcpus=0 panic=-1 mboot.isolated_pci=1'
                    : valid_driver_command_line($domain->{command_line} // ''))
                or die "$path: invalid protected mDriver configuration\n";
        }
        if ($domain->{image} eq 'mdriver' && $domain->{role} ne 'driver') {
            die "$path: mDriver requires the unprivileged driver role\n";
        }
        if ($domain->{format} eq 'linux-pvh') {
            $domain->{role} eq 'driver'
                or die "$path: Linux PVH requires the unprivileged driver role\n";
            for my $key (qw(initramfs initramfs_path command_line)) {
                exists $domain->{$key} or die "$path: Linux PVH Domain is missing $key\n";
            }
            $domain->{initramfs_path} =~ m{^\\EFI\\MBOOT\\[A-Za-z0-9._-]+$}
                or die "$path: initramfs_path must stay below \\EFI\\MBOOT\n";
            length($domain->{command_line}) <= 96 && $domain->{command_line} !~ /[^\x20-\x7e]/
                or die "$path: Linux PVH command_line must be at most 96 ASCII characters\n";
        }
        elsif ($domain->{role} eq 'ipm') {
            if (exists $domain->{initramfs} || exists $domain->{initramfs_path}) {
                ($domain->{initramfs} // '') eq 'eam'
                    && ($domain->{initramfs_path} // '') eq '\EFI\MBOOT\IPM.EAM'
                    or die "$path: invalid IPM boot module\n";
            }
            exists $domain->{command_line}
                and die "$path: native ELF Domain cannot define command_line\n";
        }
        elsif ($domain->{role} eq 'system') {
            my $has_image = exists $domain->{initramfs};
            my $has_path = exists $domain->{initramfs_path};
            $has_image == $has_path
                or die "$path: System Domain boot module requires both initramfs and initramfs_path\n";
            if ($has_path) {
                $domain->{initramfs_path} =~ m{^\\EFI\\MBOOT\\[A-Za-z0-9._-]+$}
                    or die "$path: System Domain boot module path must stay below \\EFI\\MBOOT\n";
            }
            exists $domain->{command_line}
                and die "$path: native ELF Domain cannot define command_line\n";
        }
        elsif (grep { exists $domain->{$_} } qw(initramfs initramfs_path command_line)) {
            die "$path: only System and IPM Domains may define a native boot module\n";
        }
        $domain->{autostart}
            or die "$path: current bootstrap requires autostart Domains\n";
        $domain->{restart} =~ /^(?:never|on-failure|always)$/
            or die "$path: invalid Domain restart policy\n";
        if ($domain->{restart} eq 'never') {
            $domain->{max_restarts} == 0
                or die "$path: never-restarted Domain must use max_restarts = 0\n";
        }
        else {
            $domain->{max_restarts} > 0 && $domain->{max_restarts} <= 255
                or die "$path: restarted Domain max_restarts must be 1 to 255\n";
        }
    }
    $system_domains == 1 or die "$path: exactly one System Domain is required\n";

    $ipm_domains == $root{protected}
        or die "$path: protected boot requires exactly one IPM and legacy boot requires none\n";

    if ($isolated) {
        my %requesters;
        $root{protected} && @devices && @domains == 2 + @devices && !@channels
            && !(grep { $_->{capabilities} || !$_->{autostart} || !$_->{required} } @domains)
            && !(grep { $_->{role} eq 'driver' && $_->{memory_mib} != 512 } @domains)
            or die "$path: invalid isolated NVMe contract\n";

        for my $index (0 .. $#devices) {
            my $device = $devices[$index];
            my $owner = 5 + $index;
            my $requester = $device->{requester} // 'auto';
            ($device->{profile} // '') eq 'isolated-passthrough'
                && ($device->{kind} // '') eq 'nvme' && $device->{required} && $device->{ephemeral}
                && ($device->{segment} // -1) == 0 && $requester ne 'auto'
                && $requester >= 0x18 && $requester <= 0xf0 && !($requester & 7)
                && !$requesters{$requester}++ && ($device->{domain} // 0) == $owner
                && (grep { $_->{id} == $owner && $_->{role} eq 'driver' } @domains)
                or die "$path: invalid isolated NVMe contract\n";
        }
    }

    my %device_keys = map { $_ => 1 } qw(
        segment requester kind domain required profile
        ephemeral read_only partitioned writable
        storage_disk_guid storage_partition_type_guid storage_partition_guid
    );
    for my $device (@devices) {
        for my $key (sort keys %$device) {
            $device_keys{$key} or die "$path: unknown device key $key\n";
        }
        next if $isolated || !exists $device->{profile};

        # Version 6 can express only the fixed protected adapter contract.
        $device->{profile} eq 'isolated-passthrough'
            and die "$path: isolated-passthrough requires a verified isolation group and reset path; unsupported in version 6\n";
        $device->{profile} eq 'mediated'
            or die "$path: unknown device profile\n";
        $root{protected} or die "$path: mediated devices require protected boot\n";
    }

    if ($root{protected} && !$isolated) {
        my @owners = grep { $_->{role} eq 'hardware' || $_->{capabilities} } @domains;
        if (@devices || @owners) {
            my ($owner) = @owners;
            my ($device) = @devices;
            @owners == 1 && @devices == 1 && $owner->{role} eq 'hardware'
                && $owner->{id} == 2 && $owner->{capabilities} == 3
                && $owner->{image} eq 'block-adapter' && $owner->{path} eq '\EFI\MBOOT\BLOCK.ELF'
                && $owner->{format} eq 'native-elf' && $owner->{required}
                && $owner->{restart} eq 'never' && $device->{kind} eq 'block'
                && $device->{segment} == 0 && $device->{requester} ne 'auto' && $device->{requester} == 0x18
                && $device->{domain} == 2 && $device->{required} && $device->{ephemeral}
                or die "$path: protected boot forbids direct device assignment outside the block adapter\n";
        }
    }

    # 照会と変更の経路は設定に列挙された操作がある場合だけ作る。
    my $queries = exists $root{mnu_queries} || exists $root{mnu_effects};
    if ($queries) {
        $root{protected} && !@devices
            && (grep { $_->{role} eq 'ipm' && ($_->{initramfs} // '') eq 'eam' } @domains)
            or die "$path: mnu queries require protected IPM modules without device assignments\n";
        my @names = split /,/, ($root{mnu_queries} // ''), -1;
        (!exists $root{mnu_queries} || @names) && @names <= 64 or die "$path: invalid mnu query count\n";
        my %seen;
        for my $name (@names) {
            length($name) <= 255 && $name =~ /\A::ipm(?:::[A-Za-z_][A-Za-z0-9_]*)+\z/
                && !$seen{$name}++ or die "$path: invalid or duplicate mnu query\n";
        }
        $root{mnu_queries} = join ';', sort @names;
        if (exists $root{mnu_effects}) {
            my @effects = split /,/, $root{mnu_effects}, -1;
            @effects && @effects + @names <= 64 or die "$path: invalid mnu effect count\n";
            for my $entry (@effects) {
                $entry =~ /\A(::ipm(?:::[A-Za-z_][A-Za-z0-9_]*)+)\@([1-9][0-9](?:\+[1-9][0-9])*)\z/
                    && length($1) <= 255 && !$seen{$1}++
                    or die "$path: invalid or duplicate mnu effect\n";

                my $previous = 31;
                for my $id (split /\+/, $2) {
                    $id > $previous && $id <= 95 or die "$path: invalid or duplicate mnu effect target\n";
                    $previous = $id;
                }
            }
            $root{mnu_effects} = join ';', sort @effects;
        }
        push @channels, { domain_a => 1, port_a => 17, domain_b => 4, port_b => 17 };
    }

    # 復旧専用の非特権ドメイン。通常アプリにはこの経路を割り当てない。
    my $recovery = exists $root{recovery};
    for my $domain (@domains) {
        ($domain->{image} eq 'recovery' || uc($domain->{path}) eq '\EFI\MBOOT\RECOVERY.ELF')
            and die "$path: reserved recovery image\n";
    }
    for my $channel (@channels) {
        for my $side (qw(a b)) {
            (($channel->{"domain_$side"} // 0) == 4 && ($channel->{"port_$side"} // 0) == 18)
                and die "$path: reserved IPM recovery port\n";
        }
    }
    if ($recovery) {
        $root{recovery} eq 'mapping-result-unavailable@2'
            && $root{protected} && !$queries && !@devices && !$ids{6}
            && !(grep { $_->{role} ne 'ipm' && exists $_->{initramfs} } @domains)
            && !(grep { ($_->{domain_a} // 0) == 6 || ($_->{domain_b} // 0) == 6 } @channels)
            && @domains < 8 or die "$path: unsupported recovery contract\n";
        $ids{6} = 1;
        push @domains, {
            id => 6, role => 'application', image => 'recovery', path => '\EFI\MBOOT\RECOVERY.ELF',
            format => 'native-elf', memory_mib => 40, vcpus => 1, capabilities => 0,
            required => 1, autostart => 1, restart => 'never', max_restarts => 0,
        };
        push @channels, { domain_a => 6, port_a => 18, domain_b => 4, port_b => 18 };
    }

    @channels <= 64 or die "$path: channels may contain at most 64 entries\n";
    my %endpoints;
    for my $channel (@channels) {
        for my $key (qw(domain_a port_a domain_b port_b)) {
            exists $channel->{$key} or die "$path: Event Channel is missing $key\n";
        }
        $channel->{domain_a} != $channel->{domain_b}
            or die "$path: Event Channel endpoints must use different Domains\n";
        $channel->{port_a} > 0 && $channel->{port_b} > 0
            or die "$path: Event Channel ports must be nonzero\n";
        $ids{$channel->{domain_a}} && $ids{$channel->{domain_b}}
            or die "$path: Event Channel refers to an unknown Domain\n";
        for my $endpoint (
            "$channel->{domain_a}:$channel->{port_a}",
            "$channel->{domain_b}:$channel->{port_b}",
        ) {
            !$endpoints{$endpoint}++
                or die "$path: Event Channel endpoint $endpoint is duplicated\n";
        }
    }

    if ($root{protected}) {
        # The current IPM policy binds the memory owner and its two receive ports.
        my %roles = map { $_->{id} => $_->{role} } @domains;
        my ($system) = grep { $_->{role} eq 'system' } @domains;
        my $desktop = exists $system->{initramfs};
        if ($isolated) {
            $desktop && ($roles{5} // '') eq 'driver'
                or die "$path: isolated NVMe requires System and Linux\n";
        }
        if ($desktop) {
            my ($guests, $ports) = $isolated ? (2 + scalar(@devices), 0) : @devices ? (4, 3) : (2, $queries ? 1 : 0);
            $system->{id} == 1 && $system->{image} eq 'mochios-system'
                && @domains == $guests && @channels == $ports
                or die "$path: unexpected protected System topology\n";
        } else {
            ($roles{1} // '') eq 'system' && ($roles{3} // '') eq 'application'
                or die "$path: IPM requires System 1 and Application 3\n";
        }
        my %receivers = $desktop ? () : (11 => 1, 12 => 3);
        $receivers{17} = 1 if $queries;
        $receivers{18} = 6 if $recovery;
        if (@devices && !$isolated) {
            ($roles{5} // '') eq 'driver' or die "$path: missing block client\n";
            (grep { $_->{domain_a} == 2 && $_->{domain_b} == 5
                    && $_->{port_a} == 16 && $_->{port_b} == 16 } @channels)
                or die "$path: missing block data channel\n";
            $receivers{14} = 5;
            $receivers{15} = 2;
        }
        for my $channel (@channels) {
            my ($a, $b) = $channel->{domain_a} == 4 ? qw(a b) : qw(b a);
            next unless $channel->{"domain_$a"} == 4;
            my $port = $channel->{"port_$a"};
            next unless exists $receivers{$port};
            $channel->{"domain_$b"} == $receivers{$port}
                or die "$path: incorrect IPM peer on port $port\n";
            $channel->{"port_$b"} == $port or die "$path: incorrect peer port\n";
            delete $receivers{$port};
        }
        !%receivers or die "$path: missing IPM receive channel\n";
        if (@devices && !$isolated) {
            for my $domain (2, 5) {
                my $count = grep { $_->{domain_a} == $domain || $_->{domain_b} == $domain } @channels;
                $count == 2 or die "$path: unexpected protected device channel\n";
            }
        }
    }

    @devices <= 64 or die "$path: devices may contain at most 64 entries\n";
    my %requesters;
    for my $device (@devices) {
        for my $key (qw(segment requester kind domain required)) {
            exists $device->{$key} or die "$path: device is missing $key\n";
        }
        $device->{ephemeral} = 0 unless exists $device->{ephemeral};
        $device->{read_only} = 0 unless exists $device->{read_only};
        $device->{partitioned} = 0 unless exists $device->{partitioned};
        $device->{writable} = 0 unless exists $device->{writable};
        $device->{segment} >= 0 && $device->{segment} <= 0xffff
            or die "$path: device segment is outside u16\n";
        ($device->{requester} eq 'auto' ||
            ($device->{requester} > 0 && $device->{requester} < 0xffff))
            or die "$path: device requester must be a PCI BDF or auto\n";
        $device->{kind} =~ /^(?:other|display|block|network|usb|audio|nvme|vmd)$/
            or die "$path: invalid device kind\n";
        if ($device->{requester} eq 'auto') {
            $device->{segment} == 0 && $device->{kind} =~ /^(?:display|nvme|vmd|usb|network)$/
                or die "$path: automatic selection is limited to a segment 0 display, NVMe, VMD, USB, or Ethernet controller\n";
        }
        if ($device->{kind} =~ /^(?:block|nvme|vmd)$/) {
            $device->{ephemeral} + $device->{read_only} + $device->{partitioned} + $device->{writable} == 1
                or die "$path: block devices must select exactly one storage policy\n";
            if ($device->{partitioned}) {
                for my $key (qw(storage_disk_guid storage_partition_type_guid storage_partition_guid)) {
                    exists $device->{$key}
                        or die "$path: partitioned device is missing $key\n";
                    $device->{$key} =~ /^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$/
                        or die "$path: invalid $key\n";
                    $device->{$key} !~ /^0{8}-(?:0{4}-){3}0{12}$/
                        or die "$path: $key must not be zero\n";
                }
            }
            elsif (grep { exists $device->{$_} } qw(storage_disk_guid storage_partition_type_guid storage_partition_guid)) {
                die "$path: storage GUIDs require partitioned = true\n";
            }
        }
        elsif ($device->{ephemeral} || $device->{read_only} || $device->{partitioned} || $device->{writable}) {
            die "$path: storage policies apply only to block devices\n";
        }
        $ids{$device->{domain}}
            or die "$path: device refers to an unknown Domain\n";
        my ($owner) = grep { $_->{id} == $device->{domain} } @domains;
        next if $isolated && $owner->{role} eq 'driver';
        $owner->{role} eq 'hardware'
            or die "$path: physical devices belong only to Hardware Domains\n";
        $owner->{capabilities} & 0x2
            or die "$path: device owner lacks DeviceClaim capability\n";
        my $key = "$device->{segment}:$device->{requester}";
        $key .= ":$device->{kind}" if $device->{requester} eq 'auto';
        !$requesters{$key}++
            or die "$path: duplicate device requester $key\n";
    }

    $root{domains} = \@domains;
    $root{channels} = \@channels;
    $root{devices} = \@devices;
    return \%root;
}

sub valid_driver_command_line {
    my ($line) = @_;
    return 0 if $line =~ /["\0]/;

    my ($protected, $pci_off) = (0, 0);
    for my $argument (split /\s+/, $line) {
        last if $argument eq '--';
        return 0 if $argument =~ /^mboot\.isolated[_-]pci(?:=|$)/;
        if ($argument =~ /^mboot\.protected[_-]block(?:=|$)/) {
            return 0 if $protected || $argument ne 'mboot.protected_block=1';
            $protected = 1;
        } elsif ($argument =~ /^pci(?:=|$)/) {
            return 0 if $pci_off || $argument ne 'pci=off';
            $pci_off = 1;
        }
    }
    return $protected && $pci_off;
}

sub role_id {
    my ($role) = @_;
    return 1 if $role eq 'system';
    return 2 if $role eq 'hardware';
    return 3 if $role eq 'application';
    return 4 if $role eq 'ipm';
    return 5 if $role eq 'driver';
    die "unknown Domain role: $role\n";
}

sub parse_value {
    my ($raw, $path, $line_number) = @_;
    if ($raw =~ /^'(.*)'$/) {
        return $1;
    }
    if ($raw =~ /^"((?:[^"\\]|\\.)*)"$/) {
        my $value = $1;
        $value =~ s/\\([\\"nrt])/$1 eq 'n' ? "\n" : $1 eq 'r' ? "\r" : $1 eq 't' ? "\t" : $1/ge;
        return $value;
    }
    return 1 if $raw eq 'true';
    return 0 if $raw eq 'false';
    return hex($raw) if $raw =~ /^0x[0-9a-fA-F]+$/;
    return 0 + $raw if $raw =~ /^\d+$/;
    die "$path:$line_number: unsupported value\n";
}

1;
