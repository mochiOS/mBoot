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
ok(!read_mboot_config("$FindBin::Bin/../config/qemu.toml")->{protected}, 'legacy profile');

sub rejects {
    my ($text, $reason) = @_;
    my $file = File::Temp->new();
    print {$file} $text;
    close $file;
    eval { read_mboot_config($file->filename) };
    like($@, $reason, "$reason");
}

rejects($source =~ s/protected = true/protected = false/r, qr/protected boot requires/);
rejects($source =~ s/\[\[domains\]\]\nid = 4.*//sr, qr/protected boot requires/);
rejects($source =~ s/image = "ipm"/image = "bootstrap"/r, qr/invalid IPM identity/);
rejects($source =~ s/id = 1\n/id = 2\n/r, qr/unknown Domain/);
rejects($source =~ s/domain_a = 1/domain_a = 3/r, qr/incorrect IPM peer/);
rejects($source =~ s/port_b = 12/port_b = 14/r, qr/missing IPM receive channel/);
rejects($source . "\n[[devices]]\n", qr/direct device assignment/);

done_testing();
