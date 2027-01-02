package MbootConfig;

use strict;
use warnings;
use Exporter 'import';
use Digest::SHA qw(sha256_hex);
use Encode qw(decode FB_CROAK LEAVE_SRC);

our @EXPORT_OK = qw(read_mboot_config role_id data_policy_body);

# 同じ設定を開発署名とイメージ生成の両方で使う。管理領域はバイト単位で指定する。
sub directory_rule {
    my ($setting) = @_;
    my ($parent, $file, $actions, $hex, $reserved) = $setting =~
        /\A([1-9][0-9]{0,8}):([1-9][0-9]{0,8}):(create|unlink|create,unlink|create,bind|create,bind,write,read):((?:[0-9a-f]{2}){1,255})(:reserved)?\z/;
    defined $hex && $parent != $file or die "invalid Data directory rule\n";

    my $name = pack("H*", $hex);
    decode("UTF-8", $name, FB_CROAK | LEAVE_SRC);
    $name !~ m{[\0/]} && $name ne '.' && $name ne '..' or die "invalid Data directory name\n";
    my %rights = (create => 1, unlink => 2, 'create,unlink' => 3, 'create,bind' => 0x41,
                  'create,bind,write,read' => 0x71);
    ($rights{$actions} & 0x40) && !defined $reserved and die "bind requires reserved Data extent\n";
    my $flags = $rights{$actions} | (defined $reserved ? 0x80 : 0);
    return pack("V3C", 1, $parent, $file, $flags) . $name;
}

# 開発用 Data の ext4 から名前と本体の専用ページを除く。
sub check_directory_layout {
    my $pages = shift;
    my %required = (1028 => pack("V", 32768 - $pages), 1048 => pack("V", 2),
                    1080 => pack("v", 0xef53), 1360 => pack("V", 0));
    my %ranges = map { $_ => 1 } @_;
    for my $offset (keys %required) {
        my $bytes = $required{$offset};
        $ranges{join(':', $offset, length($bytes), sha256_hex($bytes))}
            or die "missing signed Data directory layout\n";
    }
}

sub data_policy_body {
    exists $_[0]->{data_directory} && !exists $_[0]->{data_metadata}
        and die "data_directory requires signed Data metadata\n";
    my ($config) = @_;
    return '' unless exists $config->{data_metadata};
    my @ranges = split /,/, $config->{data_metadata}, -1;
    @ranges && @ranges <= 95 or die "invalid Data metadata count\n";

    my $device = $config->{devices}[0];
    my $body = "mBoot-Data-Metadata-1\0" . pack("V3", $device->{requester}, $device->{domain}, 262144);
    my $end = 0;
    for my $range (@ranges) {
        my ($start, $length, $digest, $mask) = $range =~ /\A(0|[1-9][0-9]{0,8}):([1-9][0-9]{0,3}):([0-9a-f]{64})(?::([0-9a-f]{2}))?\z/;
        defined $digest && $start >= $end && $start % 512 + $length <= 4096
            && $start + $length <= 262144 * 512 or die "invalid Data metadata range\n";
        # 割当表では指定したビットだけを固定する。通常の範囲は従来の表現を保つ。
        my $encoded = $length;
        if (defined $mask) {
            $length == 1 && hex($mask) or die "invalid Data metadata mask\n";
            $encoded |= hex($mask) << 24;
        }
        $body .= pack("V2H*", $start, $encoded, $digest);
        $end = $start + $length;
    }
    return $body unless exists $config->{data_directory};

    # 旧形式と署名の用途を分け、範囲表と名前を一つの署名で拘束する。
    my $rule = directory_rule($config->{data_directory});
    @ranges * 40 + length($rule) <= 4096 - 288 or die "Data directory rule exceeds control page\n";
    my $reserved = ord(substr($rule, 12, 1)) & 0x80;
    my $pages = ord(substr($rule, 12, 1)) & 0x40 ? 2 : 1;
    $reserved && $end > (262144 - 8 * $pages) * 512 and die "Data metadata overlaps reserved directory\n";
    check_directory_layout($pages, @ranges) if $reserved;
    my $version = $reserved ? 2 + $pages : 2;
    $version = 5 if ord(substr($rule, 12, 1)) & 0x30;
    substr($body, 0, length("mBoot-Data-Metadata-1\0")) = "mBoot-Data-Metadata-$version\0";
    return $body . $rule . pack("v", length($rule));
}

# 実機ではスロット番号から隔離グループを推定しない。
sub valid_placement {
    my ($device) = @_;
    my $rid = $device->{requester} // 'auto';
    return 0 if $rid !~ /\A[0-9]+\z/ || !$rid || $rid >= 0xffff;
    if (!exists $device->{placement}) {
        return !exists $device->{vendor_id} && !exists $device->{device_id}
            && ($device->{segment} // -1) == 0 && $rid >= 0x18 && $rid <= 0xf0 && !($rid & 7);
    }
    return 0 if $device->{placement} ne 'physical' || exists $device->{input_slots};
    for my $key (qw(segment vendor_id device_id)) {
        return 0 unless defined $device->{$key} && $device->{$key} =~ /\A[0-9]+\z/
            && $device->{$key} <= 0xffff;
    }
    return $device->{vendor_id} != 0 && $device->{vendor_id} != 0xffff;
}

sub validate_window {
    my ($path, $adapter, $window) = @_;
    for my $key (qw(group interrupts)) {
        !exists $adapter->{$key} && defined $window->{$key} && $window->{$key} =~ /^\d+$/
            or die "$path: invalid PCI window $key\n";
    }
    $window->{group} >= 2 && $window->{group} <= 256
        && ($window->{requester} eq 'auto' || exists $window->{placement} || $window->{group} == ($window->{requester} >> 3) - 2)
        && $window->{interrupts} >= 1
        && $window->{interrupts} <= 2
        or die "$path: invalid PCI window bounds\n";

    my $mode = $window->{interrupt_mode} // 'msix';
    !exists $adapter->{interrupt_mode} && ($mode eq 'msix' || ($mode eq 'msi' && $window->{interrupts} == 1))
        or die "$path: invalid PCI interrupt mode\n";

    if (exists $window->{bar_windows}) {
        !exists $adapter->{bar_windows} && !(grep { exists $window->{$_} } qw(bar mmio_offset mmio_bytes))
            or die "$path: ambiguous PCI window\n";
        my @ranges = split /,/, $window->{bar_windows}, -1;
        my ($next, $total) = (0, 0);
        for my $range (@ranges) {
            $range =~ /\A([0-5]):(32|64):uc:(registers|buffer):([0-9]{1,10}):([0-9]{1,10})\z/
                or die "$path: invalid BAR window\n";
            my ($index, $bits, $offset, $bytes) = ($1, $2, $4, $5);
            $index >= $next or die "$path: overlapping BAR layout\n";
            $next = $index + $bits / 32;
            $next <= 6 && $bytes && !($offset % 4096) && !($bytes % 4096)
                && $offset + $bytes <= 4294967296 or die "$path: invalid BAR layout\n";
            $total += $bytes;
        }
        @ranges >= 2 && $total <= 262144 or die "$path: invalid BAR total\n";
        return;
    }
    for my $key (qw(bar mmio_offset mmio_bytes)) {
        !exists $adapter->{$key} && defined $window->{$key} && $window->{$key} =~ /^\d+$/
            or die "$path: invalid PCI window $key\n";
    }
    $window->{bar} < 6
        && $window->{mmio_offset} <= 0xffffffff && !($window->{mmio_offset} & 4095)
        && $window->{mmio_bytes} > 0 && $window->{mmio_bytes} <= 262144 - $window->{mmio_offset}
        && !($window->{mmio_bytes} & 4095)
        or die "$path: invalid PCI window bounds\n";
}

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
        if (($key eq 'repair_effect' || $key eq 'repair_arguments' || $key eq 'external_objects') && $current != \%root) {
            die "$path:$line_number: $key must be a root setting\n";
        }
        if ($key eq 'data_directory') {
            $current == \%root && $raw =~ /\A(["'])[0-9a-z:,]+\1\z/
                or die "$path:$line_number: data_directory must be a root string\n";
        }
        if ($key eq 'data_metadata') {
            $current == \%root && $raw =~ /\A(["'])[0-9a-f:,]*\1\z/
                or die "$path:$line_number: data_metadata must be a root string\n";
        }
        if ($key eq 'private_application') {
            $current == \%root && $raw eq '5'
                or die "$path:$line_number: private_application must name application domain 5\n";
        }
        if ($key eq 'application_channels') {
            $current == \%root && $raw =~ /\A(["'])separate\1\z/
                or die "$path:$line_number: application_channels must be separate\n";
        }
        if ($key eq 'application_share') {
            $current == \%root && $raw =~ /\A(["'])application-to-system-readonly-once\1\z/
                or die "$path:$line_number: application_share must be the fixed read-only contract\n";
        }
        if ($key eq 'application_messages' || $key eq 'application_bytes') {
            $current == \%root && $raw =~ /\A[1-9][0-9]{0,2}\z/ && $raw <= 255
                or die "$path:$line_number: $key must be between 1 and 255\n";
        }
        if ($key eq 'process_create' || $key eq 'thread_create' || $key eq 'process_control') {
            $current == \%root && $raw eq '3'
                or die "$path:$line_number: $key must name application domain 3\n";
        }
        if ($key eq 'memory_allocate') {
            $current == \%root && $raw =~ /\A(["'])system-exclusive-once\1\z/
                or die "$path:$line_number: memory_allocate must be the root system-exclusive-once contract\n";
        }
        if ($key eq 'memory_transfer') {
            $current == \%root && $raw =~ /\A(["'])system-to-ipm-once\1\z/
                or die "$path:$line_number: memory_transfer must be the root system-to-ipm-once contract\n";
        }
        if ($key =~ /\A(?:vendor_id|device_id|segment)\z/ || ($key eq 'requester' && $raw !~ /\A(["'])auto\1\z/)) {
            $raw =~ /\A(?:[0-9]+|0x[0-9a-fA-F]+)\z/ or die "$path:$line_number: expected PCI integer\n";
        }
        if ($key eq 'mapping_limit') {
            $current == \%root && $raw =~ /^[123]$/
                or die "$path:$line_number: mapping_limit must be a root integer from 1 to 3\n";
        }
        exists $current->{$key}
            and die "$path:$line_number: duplicate key $key\n";
        $current->{$key} = parse_value($raw, $path, $line_number);
    }
    close $fh or die "cannot close $path: $!\n";

    for my $key (qw(version toolchain disk_size_mib esp_size_mib disk_guid esp_guid)) {
        exists $root{$key} or die "$path: missing $key\n";
    }
    my $isolated = $root{version} == 7;
    my $pair = $root{version} == 11;
    my $hid = $root{version} == 10 || $pair;
    my $input = $root{version} == 9;
    my $display = $root{version} == 8 || $input;
    my $windows = $display + $input;
    $root{version} == 6 || $isolated || $display || $hid or die "$path: unsupported version $root{version}\n";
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
            $root{protected} && @devices && ($isolated || $domain->{id} == 5 || (($input || $hid) && $domain->{id} == 6))
                && $domain->{required} && $domain->{restart} eq 'never'
                && $domain->{capabilities} == 0 && $domain->{format} eq 'linux-pvh'
                && $domain->{image} =~ /\Amdriver(?:-[a-z][a-z0-9]{0,31})?\z/
                && ($domain->{initramfs} // '') eq $domain->{image}
                && index($domain->{path}, '\\EFI\\MBOOT\\') == 0
                && $domain->{path} =~ /\.ELF\z/
                && index($domain->{initramfs_path} // '', '\\EFI\\MBOOT\\') == 0
                && ($domain->{initramfs_path} // '') =~ /\.CPIO\z/
                && ($isolated || $display || $hid
                    ? ($domain->{command_line} // '') eq 'rdinit=/init pci=off acpi=off maxcpus=0 panic=-1 mboot.isolated_pci=1'
                    : valid_driver_command_line($domain->{command_line} // ''))
                or die "$path: invalid protected mDriver configuration\n";
        }
        if ($domain->{image} =~ /\Amdriver(?:-[a-z][a-z0-9]{0,31})?\z/
            && $domain->{role} ne 'driver') {
            die "$path: mDriver requires the unprivileged driver role\n";
        }
        if ($domain->{format} eq 'linux-pvh') {
            $domain->{role} eq 'driver' || ($domain->{role} eq 'application'
                && $root{protected} && $root{process_create} && $domain->{id} == 3
                && $root{process_control} && $root{application_messages} && $root{application_bytes}
                && !$root{application_share} && $domain->{image} eq 'linux-application'
                && ($domain->{initramfs} // '') eq 'linux-application'
                && $domain->{path} eq '\EFI\MBOOT\LINUX.ELF'
                && ($domain->{initramfs_path} // '') eq '\EFI\MBOOT\LINUX.CPIO'
                && ($domain->{command_line} // '') eq 'rdinit=/init pci=off acpi=off maxcpus=0 panic=-1'
                && $domain->{memory_mib} >= 128 && $domain->{memory_mib} % 2 == 0)
                or die "$path: invalid protected Linux PVH role or application profile\n";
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
        $domain->{autostart} || ($root{process_create} && $domain->{id} == $root{process_create})
            or die "$path: current bootstrap requires autostart Domains\n";
        $domain->{restart} =~ /^(?:never|on-failure|always)$/
            or die "$path: invalid Domain restart policy\n";
        die "$path: protected Domains require restart = never\n"
            if $root{protected} && $domain->{restart} ne 'never';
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
                && valid_placement($device)
                && !$requesters{$requester}++ && ($device->{domain} // 0) == $owner
                && (grep { $_->{id} == $owner && $_->{role} eq 'driver' } @domains)
                or die "$path: invalid isolated NVMe contract\n";
        }
    }

    my @direct_pci = grep { ($_->{profile} // '') eq 'isolated-passthrough' } @devices;
    my $physical_count = grep { exists $_->{placement} } @direct_pci;
    die "$path: mixed physical and Q35 placement\n" if $physical_count && $physical_count != @direct_pci;

    my %device_keys = map { $_ => 1 } qw(
        segment requester kind domain required profile
        ephemeral read_only partitioned writable
        storage_disk_guid storage_partition_type_guid storage_partition_guid
    );
    if ($hid || $display) {
        my @direct = @devices;
        my $adapter = $hid ? {} : shift @direct;
        if ($hid) {
            $root{protected} && @direct == 1 + $pair && @domains == 3 + $pair && !@channels
                && (grep { $_->{role} eq 'system' && $_->{id} == 1 && exists $_->{initramfs} } @domains)
                && (grep { $_->{role} eq 'ipm' && $_->{id} == 4 } @domains)
                && !(grep { !$_->{required} || !$_->{autostart} || $_->{capabilities} ||
                            $_->{restart} ne 'never' } @domains)
                or die "$path: invalid protected input topology\n";
        } else {
            $root{protected} && @direct == $windows && @domains == 3 + $windows && !@channels
                && ($adapter->{profile} // '') eq 'mediated' && $adapter->{writable}
                && !(grep { !$_->{required} || !$_->{autostart} || $_->{restart} ne 'never' } @domains)
                or die "$path: invalid protected display topology\n";
        }
        my %assigned = $hid ? () : ($adapter->{requester} => 1);
        for my $index (0 .. $#direct) {
            my $window = $direct[$index];
            my $owner = $hid && !$pair ? 6 : 5 + $index;
            my $kind = ($hid || $index) ? 'usb' : 'display';
            ($window->{profile} // '') eq 'isolated-passthrough'
                && ($window->{kind} // '') eq $kind && $window->{required}
                && $window->{domain} == $owner
                && ($window->{requester} eq 'auto'
                    ? ($hid && $window->{segment} == 0
                        && !grep { exists $window->{$_} } qw(placement vendor_id device_id input_slots input_msi_bytes bar_windows interrupt_mode))
                    : valid_placement($window))
                && ($window->{requester} eq 'auto' || !$assigned{$window->{requester}}++)
                && (grep { $_->{id} == $owner && $_->{role} eq 'driver'
                    && $_->{memory_mib} >= 40 && $_->{memory_mib} % 2 == 0 } @domains)
                or die "$path: invalid protected $kind topology\n";

            validate_window($path, $adapter, $window);
            if ($window->{requester} eq 'auto') {
                $window->{bar} == 0 && !$window->{mmio_offset} && $window->{interrupts} == 2
                    or die "$path: invalid PCI window for discovered input\n";
            }
        }
        if ($pair) {
            ($direct[0]{requester} eq 'auto') == ($direct[1]{requester} eq 'auto')
                && $direct[0]{group} != $direct[1]{group} && !grep { exists $_->{input_slots} } @direct
                or die "$path: expected two independent input controllers\n";
        }
        if ($hid && exists $direct[0]{input_slots}) {
            my $slots = $direct[0]{input_slots};
            $slots =~ /\A[0-9]+\z/ && $slots <= 0x7ffffff0 && !($slots & 15)
                && ($slots & (1 << ($direct[0]{requester} >> 3)))
                or die "$path: invalid live input slots\n";
            $device_keys{input_slots} = 1;
            if (exists $direct[0]{input_msi_bytes}) {
                my $usb = $direct[0];
                my @sizes = split /,/, $usb->{input_msi_bytes}, -1;
                my $previous = 0;
                @sizes && @sizes <= 2 && ($usb->{interrupt_mode} // 'msix') eq 'msix'
                    && !exists $usb->{bar_windows} && $usb->{bar} == 0 && $usb->{mmio_offset} == 0
                    or die "$path: invalid input MSI alternatives\n";
                for my $size (@sizes) {
                    $size =~ /\A[1-9][0-9]*\z/ && $size >= 4096 && $size <= 262144
                        && $size > $previous && !($size & ($size - 1))
                        or die "$path: invalid input MSI size\n";
                    $previous = $size;
                }
                $device_keys{input_msi_bytes} = 1;
            }
        }
        $device_keys{$_} = 1 for qw(group bar mmio_offset mmio_bytes interrupts bar_windows interrupt_mode);
    }
    for my $device (@devices) {
        for my $key (sort keys %$device) {
            next if ($isolated || $display || $hid) && ($device->{profile} // '') eq 'isolated-passthrough'
                && $key =~ /\A(?:placement|vendor_id|device_id)\z/;
            $device_keys{$key} or die "$path: unknown device key $key\n";
        }
        next if $isolated || $display || $hid || !exists $device->{profile};

        # Version 6 can express only the fixed protected adapter contract.
        $device->{profile} eq 'isolated-passthrough'
            and die "$path: isolated-passthrough requires a verified isolation group and reset path; unsupported in version 6\n";
        $device->{profile} eq 'mediated'
            or die "$path: unknown device profile\n";
        $root{protected} or die "$path: mediated devices require protected boot\n";
    }

    my $data_volume = $root{protected} && !$isolated && @devices == 1 + $windows
        && $devices[0]{writable} && ($devices[0]{profile} // '') eq 'mediated'
        && @domains == 3 + $windows && !@channels;
    if ($root{protected} && !$isolated && !$hid) {
        my @owners = grep { $_->{role} eq 'hardware' || $_->{capabilities} } @domains;
        if (@devices || @owners) {
            my ($owner) = @owners;
            my ($device) = @devices;
            @owners == 1 && @devices == 1 + $windows && $owner->{role} eq 'hardware'
                && $owner->{id} == 2 && $owner->{capabilities} == 3
                && $owner->{image} eq 'block-adapter' && $owner->{path} eq '\EFI\MBOOT\BLOCK.ELF'
                && $owner->{format} eq 'native-elf' && $owner->{required}
                && $owner->{restart} eq 'never' && $device->{kind} eq 'block'
                && $device->{segment} == 0 && $device->{requester} ne 'auto' && $device->{requester} == 0x18
                && $device->{domain} == 2 && $device->{required} && ($device->{ephemeral} || $data_volume)
                or die "$path: protected boot forbids direct device assignment outside the block adapter\n";
        }
    }

    $root{application_messages} //= 0;
    $root{application_bytes} //= 0;
    my $app_ipc = $root{application_messages} || $root{application_bytes};
    !$app_ipc || ($root{application_messages} && $root{application_bytes} && $root{process_control})
        or die "$path: application IPC requires control and both budgets\n";
    $root{application_share} //= '';
    my $separate = $root{application_channels} // '';
    !$separate || ($root{application_share} && $app_ipc)
        or die "$path: separate channels require both application contracts\n";
    !$root{application_share} || ((!$app_ipc || $separate) && $root{process_control})
        or die "$path: application sharing requires dedicated channels and control\n";
    my $app_channels = $app_ipc || $root{application_share};
    my $process_ports = $separate ? 5 : $app_channels ? 3 : 1;
    $root{process_create} //= 0;
    $root{thread_create} //= 0;
    $root{process_control} //= 0;
    !$root{process_control} || $root{process_control} == $root{process_create}
        or die "$path: control requires the created application\n";
    $root{process_create} == $root{thread_create}
        or die "$path: process and first thread must name the same application\n";
    $root{mapping_limit} //= 1;
    $root{memory_transfer} //= '';
    $root{memory_allocate} //= '';
    my $window = $root{memory_transfer} || $root{memory_allocate};
    if ($root{process_create}) {
        my ($app) = grep { $_->{id} == $root{process_create} } @domains;
        !$window && $root{protected} && $root{version} == 6 && $root{mapping_limit} == 1
            && @domains == 3 && @channels == $process_ports && !@devices && !$root{recovery}
            && !exists $root{mnu_queries} && !exists $root{mnu_effects} && !exists $root{external_objects}
            && $app && $app->{role} eq 'application' && !$app->{autostart}
            && ($app->{format} eq 'linux-pvh' || ($app->{image} eq 'bootstrap'
                && $app->{memory_mib} == 40 && $app->{format} eq 'native-elf' && $app->{path} eq '\EFI\MBOOT\APP.ELF'))
            && !(grep { $_->{capabilities} || !$_->{required} } @domains)
            && (grep { $_->{id} == 1 && $_->{image} eq 'mochios-system' && exists $_->{initramfs} } @domains)
            && (grep { $_->{id} == 4 && $_->{role} eq 'ipm' && ($_->{initramfs} // '') eq 'eam' } @domains)
            or die "$path: expected a signed and initially stopped application\n";
    }
    if ($root{memory_allocate}) {
        !$root{memory_transfer} && @domains == 2 && @channels == 1
            && !exists $root{mnu_queries} && !exists $root{mnu_effects} && !exists $root{external_objects}
            && (grep { $_->{id} == 1 && $_->{image} eq 'mochios-system' && exists $_->{initramfs} } @domains)
            or die "$path: allocation requires an exclusive System channel\n";
    }
    if ($window) {
        $root{version} == 6 && $root{mapping_limit} == 1 && !@devices && !$root{recovery}
            && (grep { $_->{id} == 4 && $_->{role} eq 'ipm' && ($_->{initramfs} // '') eq 'eam'
                       && $_->{initramfs_path} eq '\EFI\MBOOT\IPM.EAM' } @domains)
            or die "$path: memory transfer requires a dedicated signed IPM window\n";
    }
    if ($root{mapping_limit} > 1 || $window) {
        my $connected = grep {
            $_->{port_a} == 11 && $_->{port_b} == 11 &&
                (($_->{domain_a} == 1 && $_->{domain_b} == 4) ||
                 ($_->{domain_a} == 4 && $_->{domain_b} == 1))
        } @channels;
        $root{protected} && !$isolated && $connected
            or die "$path: multiple mappings require protected port 11\n";
    }

    # 照会と変更の経路は設定に列挙された操作がある場合だけ作る。
    my $queries = exists $root{mnu_queries} || exists $root{mnu_effects};
    my $repair = exists $root{repair_effect};
    if (exists $root{repair_arguments}) {
        $repair && $root{mnu_queries} && $root{mnu_effects}
            && $root{repair_arguments} =~ /\A(?:[0-9a-f]{2}){1,1024}\z/
            or die "$path: invalid repair arguments or missing operation bindings\n";
    }
    # 起動時の読取り専用オブジェクトは型名と論理IDで指定し、権限を付与しない。
    my %external;
    if (exists $root{external_objects}) {
        my @entries = split /,/, $root{external_objects}, -1;
        @entries && @entries <= 16 or die "$path: invalid external object count\n";
        my $previous = 31;
        for my $entry (@entries) {
            $entry =~ /\A((?:::[A-Za-z_][A-Za-z0-9_]*){2,})\@([1-9][0-9])=(0|[1-9][0-9]{0,19})\z/
                or die "$path: invalid external object\n";
            my ($type, $id, $state) = ($1, $2, $3);
            length($type) <= 255 && $type !~ /\A::(?:ea|ipm)::/ && $id > $previous && $id <= 95
                && (length($state) < 20 || $state le '18446744073709551615')
                or die "$path: invalid external type, ID or state\n";
            $external{$id} = 1;
            $previous = $id;
        }
        $root{external_objects} = join ';', @entries;
    }
    if ($queries || $repair || %external) {
        # デスクトップでは署名済みの不変条件と読取り専用の初期値だけを追加できる。
        my $state_only = $input && $data_volume && %external && !$queries && !$repair;
        $root{protected} && (!@devices || $state_only)
            && (grep { $_->{role} eq 'ipm' && ($_->{initramfs} // '') eq 'eam' } @domains)
            or die "$path: bindings require protected IPM modules and a compatible device profile\n";
        my @names = split /,/, ($root{mnu_queries} // ''), -1;
        (!exists $root{mnu_queries} || @names) && @names <= 64 or die "$path: invalid mnu query count\n";
        my %seen;
        for my $name (@names) {
            length($name) <= 255 && $name =~ /\A::ipm(?:::[A-Za-z_][A-Za-z0-9_]*)+\z/
                && !$seen{$name}++ or die "$path: invalid or duplicate mnu query\n";
        }
        $root{mnu_queries} = join ';', sort @names if $queries;
        for my $field (qw(mnu_effects repair_effect)) {
            next unless exists $root{$field};
            my $label = $field eq 'repair_effect' ? 'repair effect' : 'mnu effect';
            my @effects = split /,/, $root{$field}, -1;
            @effects && ($field ne 'repair_effect' || @effects == 1)
                && @effects + keys(%seen) <= 64 or die "$path: invalid effect count for $field\n";
            for my $entry (@effects) {
                $entry =~ /\A(::ipm(?:::[A-Za-z_][A-Za-z0-9_]*)+)\@([1-9][0-9](?:\+[1-9][0-9])*)\z/
                    && length($1) <= 255 && !$seen{$1}++
                    or die "$path: invalid or duplicate $label\n";

                my $previous = 31;
                for my $id (split /\+/, $2) {
                    !$external{$id} or die "$path: read-only external target in $label\n";
                    $id > $previous && $id <= 95 or die "$path: invalid or duplicate $label target\n";
                    $previous = $id;
                }
            }
            $root{$field} = join ';', sort @effects;
        }
        push @channels, { domain_a => 1, port_a => 17, domain_b => 4, port_b => 17 } if $queries;
    }

    # 復旧専用の非特権ドメイン。通常アプリにはこの経路を割り当てない。
    my $recovery_port;
    for my $domain (@domains) {
        ($domain->{image} eq 'recovery' || uc($domain->{path}) eq '\EFI\MBOOT\RECOVERY.ELF')
            and die "$path: reserved recovery image\n";
    }
    for my $channel (@channels) {
        for my $side (qw(a b)) {
            my $port = $channel->{"port_$side"} // 0;
            (($channel->{"domain_$side"} // 0) == 4 && ($port == 18 || $port == 19))
                and die "$path: reserved IPM recovery port\n";
        }
    }
    if (exists $root{recovery}) {
        # 論理停止の通知だけでは、メモリ再発行の経路を有効にしない。
        $recovery_port = 18 if $root{recovery} eq 'mapping-result-unavailable@2' && !$queries;
        $recovery_port = 19 if $root{recovery} eq 'logical-stop-notice'
            && $repair && $root{mnu_queries} && $root{mnu_effects};

        $recovery_port && $root{protected} && !@devices && !$ids{6}
            && !(grep { $_->{role} ne 'ipm' && exists $_->{initramfs} } @domains)
            && !(grep { ($_->{domain_a} // 0) == 6 || ($_->{domain_b} // 0) == 6 } @channels)
            && @domains < 8 or die "$path: unsupported recovery contract\n";
        $ids{6} = 1;
        push @domains, {
            id => 6, role => 'application', image => 'recovery', path => '\EFI\MBOOT\RECOVERY.ELF',
            format => 'native-elf', memory_mib => 40, vcpus => 1, capabilities => 0,
            required => 1, autostart => 1, restart => 'never', max_restarts => 0,
        };
        push @channels, { domain_a => 6, port_a => $recovery_port, domain_b => 4, port_b => $recovery_port };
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

    if ($root{private_application}) {
        my ($app) = grep { $_->{id} == 5 } @domains;
        $root{version} == 6 && $root{protected} && $queries && !$root{process_create}
            && !$window && !$root{recovery} && !@devices && @domains == 3 && @channels == 1
            && $app && $app->{role} eq 'application' && $app->{image} eq 'private'
            && $app->{path} eq '\EFI\MBOOT\PRIVATE.ELF' && $app->{memory_mib} == 40
            && !exists $app->{initramfs} && !grep { $_->{capabilities} || !$_->{required}
                || $_->{vcpus} != 1 || $_->{restart} ne 'never' } @domains
            or die "$path: invalid private Application topology\n";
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
            my ($guests, $ports) = $root{private_application} ? (3, 1) : $root{process_create} ? (3, $process_ports) : ($isolated || $hid) ? (2 + scalar(@devices), 0) : $data_volume ? (3 + $windows, 0) : @devices ? (4, 3) : (2, ($queries || $window) ? 1 : 0);
            $system->{id} == 1 && $system->{image} eq 'mochios-system'
                && @domains == $guests && @channels == $ports
                or die "$path: unexpected protected System topology\n";
        } else {
            ($roles{1} // '') eq 'system' && ($roles{3} // '') eq 'application'
                or die "$path: IPM requires System 1 and Application 3\n";
        }
        my %receivers = $desktop ? () : (11 => 1, 12 => 3);
        $receivers{11} = 1 if $window || $app_channels;
        $receivers{12} = 3 if $app_channels;
        $receivers{31} = 1 if $separate;
        $receivers{32} = 3 if $separate;
        $receivers{20} = 1 if $root{process_create};
        $receivers{17} = 1 if $queries;
        $receivers{$recovery_port} = 6 if $recovery_port;
        if (@devices && !$isolated && !$hid && !$data_volume) {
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
        if (@devices && !$isolated && !$hid && !$data_volume) {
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
        next if ($isolated || $display || $hid) && $owner->{role} eq 'driver';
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
    if (exists $root{data_metadata} || exists $root{data_directory}) {
        $data_volume or die "$path: data_metadata requires a protected Data volume\n";
        data_policy_body(\%root);
    }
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
