#!/usr/local/cpanel/3rdparty/bin/perl
# CSI - cPanel Security Investigator
# Current Maintainer: Peter Elsner

use strict;
my $version = "3.6.10";
use Cpanel::Config::LoadWwwAcctConf();
use Cpanel::Config::LoadCpConf();
use Cpanel::Config::LoadUserDomains();
use Digest::SHA qw(sha256_hex);
use Text::Tabs;
$tabstop = 4;
use File::Basename;
use File::Path;
use File::Find;
use File::stat;
use IO::Prompt;
use LWP::UserAgent;
use DateTime;
use HTTP::Tiny;
use Cpanel::FindBin        ();
use Cpanel::Version        ();
use Cpanel::Kernel::Status ();
use Cpanel::IONice         ();
use Cpanel::OSSys::Env;    ();
use Cpanel::PwCache        ();
use Cpanel::PwCache::Get   ();
use Cpanel::SafeRun::Timed ();
use Cpanel::SafeRun::Errors();
use Cpanel::Validate::IP   ();
use utf8;
use JSON::PP;
use List::MoreUtils qw(uniq);
use Math::Round;
use POSIX;
use Getopt::Long;
use Path::Iterator::Rule;
use IO::Socket::INET;
use Term::ANSIColor qw(:constants);
use Time::Piece;
use Time::Seconds;
$Term::ANSIColor::AUTORESET = 1;
our $RUN_STATE;
our $gl_is_kernel=0;
my $kcare_patchinfo;    # cached output of: kcarectl --patch-info
our %CSI_REPORTED_FILES;
binmode(STDOUT, ':encoding(UTF-8)');

my @susp_authkeys;

my $checkmark = GREEN "\x{2713}";

###################################################
# Check to see if the calling user is root or not #
###################################################
if ( $> != 0 ) {
    print "This script must be run as root\n";
    exit;
}

_init_run_state();
if ( exists $ENV{'PACHA_AUTOFIXER'} ) {
    _set_run_type('cptech');
}
elsif ( defined $ENV{'HISTFILE'}
    and index( $ENV{'HISTFILE'}, 'cpanel_ticket' ) != -1 )
{
    _set_run_type('cptech');
}
else {
    foreach ( @ENV{ 'SSH_CLIENT', 'SSH_CONNECTION' } ) {
        next unless defined $_;

        next unless m{\A (184\.94\.197\.[2-6]|208\.74\.123\.98|104\.30\.179\.199|104\.30\.174\.141|2a09:bac0:1001:68e:|2a09:bac0:1000:16c2:)}xms;
        _set_run_type('cptech');
        last;
    }
}

my $rootdir = "/root";
my $csidir  = "$rootdir/CSI";
our @HISTORY;
our $CPANEL_CONFIG_FILE = q{/var/cpanel/cpanel.config};
my $conf             = Cpanel::Config::LoadWwwAcctConf::loadwwwacctconf();
my $cpconf           = Cpanel::Config::LoadCpConf::loadcpconf();
my $allow_accesshash = $cpconf->{'allow_deprecated_accesshash'};
my $sha256only;
my $SESSIONS_DIR  = "/var/cpanel/sessions";
my $ACCESS_LOG    = "/usr/local/cpanel/logs/access_log";
my @FINDINGS;
my @FINDING_SESSIONS;
my @FINDING_TOKENS;
my @FINDING_SEVERITIES;
my $COUNT_CRITICAL = 0;
my $COUNT_WARNING  = 0;
my $COUNT_INFO     = 0;
my $COUNT_ATTEMPT  = 0;
my %SEV_RANK = ( CRITICAL => 3, WARNING => 2, ATTEMPT => 1, INFO => 0 );
our $HOMEDIR       = $conf->{'HOMEDIR'};
our @FILESTOSCAN   = undef;
our $rootkitsfound = 0;
our @process_list = get_process_list();
my $hostname = run_quiet( 10, 'hostname', '-f' );
chomp $hostname if defined $hostname;
if ( not length($hostname) ) {
    $hostname = hostname();
}

###########################################################
# Parse positional parameters for flags and set variables #
###########################################################
# Set defaults for positional parameters
my ( $userscan, $full, $help, $debug, $shadow, $hashscan, $symlink, $customdir, $scan, $skipkernel, %process, %ipcs, $distro, $distro_version, $distro_major, $distro_minor, $ignoreload, $overwrite, $cron, $skipauthchk);

get_ipcs_hash( \%ipcs );

$distro       = Cpanel::OS->_instance->distro;
$distro_major = Cpanel::OS->_instance->major;
$distro_minor = Cpanel::OS->_instance->minor;
$distro_version = $distro_major . "." . $distro_minor;

our $OS_RELEASE = ucfirst($distro) . " Linux release " . $distro_version;
our $HTTPD_PATH = get_httpd_path();
our $LIBKEYUTILS_FILES_REF = build_libkeyutils_file_list();
our $IPCS_REF;
our $PROCESS_REF;
our @RPM_LIST;
our $OPT_TIMEOUT;
GetOptions(
    'userscan=s'  => \$userscan,
    'customdir=s' => \$customdir,
    'full'        => \$full,
    'skipauthchk' => \$skipauthchk,
    'shadow'      => \$shadow,
    'symlink'     => \$symlink,
    'hashscan'    => \$hashscan,
    'ignoreload'  => \$ignoreload,
    'help'        => \$help,
    'debug'       => \$debug,
    'overwrite'   => \$overwrite,
    'cron'        => \$cron,
    'skipkernel'  => \$skipkernel,
);

#######################################
# Set variables needed for later subs #
#######################################
our $CSISUMMARY;
our @SUMMARY = ();
our @RECOMMENDATIONS;
our @INFO;
my $content=get_hashes();
our @knownhashes = split /\n/, $content;
my $docdir = '/usr/share/doc';
check_for_touchfile();

my @logfiles = ( '/var/log/wtmp' );
if ( ! -e '/var/cpanel/dnsonly' ) {
    push @logfiles, '/var/log/apache2/access_log';
    push @logfiles, '/var/log/apache2/error_log';
}

if ( $distro eq "ubuntu" ) {
    push @logfiles, '/var/log/syslog';
    push @logfiles, '/var/log/kern.log';
    push @logfiles, '/var/log/auth.log';
    push @logfiles, '/var/log/mail.log';
}
else {
    push @logfiles, '/var/log/messages';
    push @logfiles, '/var/log/maillog';
    push @logfiles, '/var/log/secure';
    push @logfiles, '/var/log/cron';
}

######################
# Run code main body #
######################
if ($help) {
    show_help();
    exit;
}

if ( $cron ) {
    $overwrite=1;
    $full=1;
    logit("Running with cron switch (full, and overwrite are automatically added)");
}
check_previous_scans();
logit("=== STARTING CSI on $hostname ===");

sub get_loadavg {
    my ($load_avg) = (
        split(
            /\s+/,
            run_quiet( 0, 'cat', '/proc/loadavg' )
        )
    )[0];
    chomp($load_avg);
    return $load_avg;
}

my $corecnt = run_quiet( 0, 'nproc' );
chomp($corecnt);
my $loadavg = get_loadavg();

if ( $loadavg > ( $corecnt * 3 ) && !$ignoreload ) {
    print RED
"Load Average is too high ($loadavg) which is greater than 3 times the number of cores\n";
    print WHITE "If you really want to continue, pass --ignoreload\n";
    logit( 'Load average too high: ' . $loadavg );
    exit;
}

my %cpconf = get_conf($CPANEL_CONFIG_FILE);
if ( Cpanel::IONice::ionice( 'best-effort', exists $cpconf{'ionice_log_processing'} ? $cpconf{'ionice_log_processing'} : 6)) {
    print_info( "Setting I/O priority to reduce system load: " . Cpanel::IONice::get_ionice() . "\n" );
    setpriority( 0, 0, 19 );
}

my $scanstarttime = Time::Piece->new;
print_header( YELLOW "Scan started on $scanstarttime" );
logit("Scan started on $scanstarttime");
logit("Showing disclaimer");
print_info("Usage: /root/csi.pl [functions] [options]");
print_info("See --help for a full list of options");
print_normal('');
disclaimer();
print_header(
    "Checking for RPM database corruption and repairing as necessary...")
  unless ( $distro eq "ubuntu" );

my $findRPMissues =
  run_quiet( 0,
    '/usr/local/cpanel/scripts/find_and_fix_rpm_issues' )
  unless ( $distro eq "ubuntu" );
my $isRPMYUMrunning = rpm_yum_running_chk();

if ($userscan) {
    my $usertoscan = $userscan;
    chomp($usertoscan);
    userscan($usertoscan);
    exit;
}

logit("Running default scan");
scan();
my $scanendtime = Time::Piece->new;
print_header( YELLOW "\nScan completed on $scanendtime" );
logit("Scan completed on $scanendtime");
my $scantimediff = ( $scanendtime - $scanstarttime );
my $scanTotTime  = $scantimediff->pretty;
$scanTotTime = $scanTotTime . "\n";
print_header("Elapsed Time: $scanTotTime");
logit("Elapsed Time: $scanTotTime");
logit("=== COMPLETED CSI ===");
if ( $cron ) {
    send_email();
}
exit;

########
# Subs #
########

sub show_help {
    print_header("\ncPanel Security Investigator Version $version");
    print_header(
"Usage: /usr/local/cpanel/3rdparty/bin/perl csi.pl [options]\n"
    );
    print_header("Functions");
    print_header("=================");
    print_status("With no arguments [WHICH IS THE DEFAULT] a quick scan is performed.");
    print_normal(" ");
    print_status( "--userscan cPanelUser  Installs Yara if not already installed & performs a Yara scan for a single cPanel User.");
    print_normal(" ");
    print_header("Additional scan options available");
    print_header("=================");
    print_header( "--shadow     Performs a check on all email accounts looking for variants of shadow.roottn hack.");
    print_header( "--symlink    Performs a symlink hack check for all accounts.");
    print_header( "--skipkernel Skip kernel update checks. Useful if a custom kernel is installed and kernel checking fails.");
    print_header( "--hashscan   check for system files against known hashes.");
    print_header( "--full       Performs all of the above checks - very time consuming. Can cause HIGH LOAD DURING YARA SCANS!!!");
    print_header( "--skipauthchk - Skip check for infected openssh backdoors");
    print_header( "--overwrite  Overwrite last summary and skip creation of new CSI directory under root.");
    print_header( "--cron       Run via cron. Note: --full, --overwrite options will also be passed.");
    print_header( "--debug      Shows additional extrenuous info including errors if any. Use only at direction of cPanel Support.");
    print_normal(" ");
    print_header("Examples");
    print_header("=================");
    print_status("            /root/csi.pl with no arguments does a quick scan [DEFAULT]");
    print_status("            /root/csi.pl --symlink");
    print_status("            /root/csi.pl --skipkernel");
    print_status("            /root/csi.pl --full [--skipauthchk]");
    print_status("            /root/csi.pl --overwrite");
    print_status("            /root/csi.pl --cron [ add this to roots crontab or to a file in /etc/cron.d or /etc/cron.daily ]");
    print_status("Userscan ");
    print_status("            /root/csi.pl --userscan myuser");
    print_status(
        "            /root/csi.pl --userscan myuser --customdir mycustomdir");
    print_status(
"            (must be relative to the myuser homedir and defaults to public_html if non-existent!"
    );
    print_normal(" ");
}

sub disclaimer {
    print_normal('');
    print_header(
'########################################################################'
    );
    print_header(
'### DISCLAIMER! cPanel\'s Technical Support does not provide            #'
    );
    print_header(
'### security consultation services. The only support services we       #'
    );
    print_header(
'### can provide at this time is to perform a minimal analysis of the   #'
    );
    print_header(
'### possible security breach solely for the purpose of determining if  #'
    );
    print_header(
'### cPanel\'s software was involved or used in the security breach.     #'
    );
    print_header(
'########################################################################'
    );
    print_header(
'### As with any anti-malware scanning system false positives may occur #'
    );
    print_header(
'### If anything suspicious is found, it should be investigated by a    #'
    );
    print_header(
'### professional security consultant. There are never any guarantees   #'
    );
    print_header(
'########################################################################'
    );
    print_normal('');
}

# BEGIN DEFAULT SCAN HERE!

sub scan {
    print_normal('');
    print_header('[ Starting cPanel Security Investigator SCAN Mode ]');
    print_header("[ System: $OS_RELEASE ]");
    print_normal('');
    print_header("[ Available flags when running csi.pl scan ]");
    print_header(
        MAGENTA '[     --full Performs a more compreshensive scan (includes the options below)]' );
    print_header( MAGENTA '[     --shadow Scans all accounts for variants of shadow.roottn email hack ]');
    print_header( MAGENTA '[     --symlink Scans for symlink hacks going back to / ]' );
    print_header( MAGENTA '[     --hashscan check for system files against known hashes / ]' );
    print_header( MAGENTA '[     check for infected openssh backdoors unless --skipauthchk is also passed / ]' );
    print_header( MAGENTA '[     check for Log4JShell hack attempts in log files / ]' );
    print_header( MAGENTA '[     check for infections using YARA rules / ]' );
    # RIGHT HERE
    print_normal('');

    logit("Checking log files");
    run_with_spinner('Checking log files', \&check_logfiles);

    logit("Checking for bad UIDs");
    run_with_spinner('Checking for bad UIDs', \&check_uids);

    logit("Checking /etc/passwd for suspicious users");
    run_with_spinner('Checking /etc/passwd file for suspicious users', \&check_for_suspicious_user);

    logit("Checking /etc/hosts for suspicious entries");
    run_with_spinner('Checking /etc/hosts file for suspicious entries', \&check_hosts_file);

    logit("Checking /usr/local/cpanel/logs/access_log for cpanel_bulk_injector_hard");
    run_with_spinner('Checking cPanel Access Log', \&check_for_cpanel_bulk_injector_hard);

    logit("Checking for known IoC's");
    run_with_spinner('Checking for Linux Lady', \&check_for_linux_lady);
    run_with_spinner('Checking for Twink', \&check_for_twink);
    run_with_spinner('Checking for cronRAT', \&check_for_cronRAT);
    run_with_spinner('Checking for NCOM Rootkit', \&check_for_ncom_rootkit);
    run_with_spinner('Checking for evidence of suspicious environment variables', \&check_env_for_susp_vars);
    run_with_spinner('Checking for perfcc', \&check_for_perfcc);
    run_with_spinner('Checking for xBash (MySQL Ransomware)', \&check_for_xbash);
    run_with_spinner('Checking for cDorked A', \&check_for_cdorked_A);
    run_with_spinner('Checking for cDorked B', \&check_for_cdorked_B);
    run_with_spinner('Checking for SuckIt Rootkit', \&check_for_suckit);
    run_with_spinner('Checking authorized_keys file', \&check_authorized_keys_file);
    run_with_spinner('Checking for libkeyutils symbols', \&check_for_libkeyutils_symbols);
    run_with_spinner('Checking for unowned libkeyutils files', \&check_for_unowned_libkeyutils_files);
    run_with_spinner('Checking for evasive libkey', \&check_for_evasive_libkey);
    run_with_spinner('Checking for keyutils/SSH backdoor (AuthorizedKeysFile /proc/self/environ trick)', \&check_for_keyutils_ssh_backdoor);
    run_with_spinner('Checking for libkeyutils LD_PRELOAD persistence', \&check_for_libkeyutils_preload);
    run_with_spinner('Checking for hidden libkeyutils files (syscall-level)', \&check_for_hidden_keyutils);
    run_with_spinner('Checking for libkeyutils soname symlink abuse', \&check_for_libkeyutils_soname_symlink);
    run_with_spinner('Checking for generic preload backdoor markers in mapped shared libraries', \&check_for_generic_sharedlib_backdoor);
    run_with_spinner('Checking for RefluXFS Kernel Privilege Escalation', \&check_for_refluxfs);
    run_with_spinner('Checking for Ebury SSH G', \&check_for_ebury_ssh_G);
    run_with_spinner('Checking for Ebury SSH shmem', \&check_for_ebury_ssh_shmem);
    run_with_spinner('Checking for Mélofée', \&check_for_melofee);
    run_with_spinner('Checking for Glutton PHP', \&check_for_glutton_php);
    run_with_spinner('Checking for Ebury Socket', \&check_for_ebury_socket);
    run_with_spinner('Checking for Ebury 2024 IOCs', \&check_for_ebury_2024_IOCs);
    run_with_spinner('Checking for Dragnet Bot', \&check_for_dragnet);
    run_with_spinner('Checking for Exim Vulnerability', \&check_for_exim_vuln);
    run_with_spinner('Checking for HiddenWasp', \&check_for_hiddenwasp);
    run_with_spinner('Checking for FritzFrog', \&check_for_fritzfrog);
    run_with_spinner('Checking for NgioWeb', \&check_for_ngioweb);
    run_with_spinner('Checking for DrtyCow Passwd', \&check_for_dirtycow_passwd);
    run_with_spinner('Checking for Lilocked/FileNew/Sorry/Monti Ransomware', \&check_for_ransomware_all);
    run_with_spinner('Checking for Sedexp', \&check_for_sedexp);
    run_with_spinner('Checking for JungleSec Ransomware', \&check_for_junglesec);
    run_with_spinner('Checking for PanChan', \&check_for_panchan);
    run_with_spinner('Checking for CHAOS', \&check_for_chaos);
    run_with_spinner('Checking for Pack2TheRoot', \&check_for_pack2theroot);
    run_with_spinner('Checking for BPFDoor', \&check_for_bpfdoor);
    run_with_spinner('Checking for SysGoRAT', \&check_for_sysgorat);

    logit("Checking installed packages for CVEs");
    run_with_spinner('Checking installed packages for CVEs', \&check_for_cve_vulnerabilities);

    logit("Checking Docker container for possible escapes");
    run_with_spinner('Checking Docker container for possible escapes', \&check_for_docker_container_escape);

    logit("Checking for suspicious environ in /proc/*/");
    run_with_spinner('Checking for suspicious environ in /proc/*/', \&check_proc_environ);

    logit("Checking for suspicious /etc/rc.modules file");
    run_with_spinner('Checking for suspicious /etc/rc.modules file', \&check_for_susp_rc_modules);

    logit("Checking for Free Download Manager Malware");
    run_with_spinner('Checking for Free Download Manager Malware', \&check_for_freedownloadmanager_malware);

    logit("Checking if Use MD5 passwords with Apache is disabled");
    run_with_spinner('Checking if Use MD5 passwords with Apache is disabled', \&chk_md5_htaccess);

    logit("Checking for index file in /tmp and $HOMEDIR");
    run_with_spinner("Checking for index.html in /tmp and $HOMEDIR", \&check_index);

    logit("Checking for suspicious files");
    run_with_spinner('Checking for suspicious files', \&look_for_suspicious_files);


    logit("Checking for suspicious ELF binaries");
    run_with_spinner('Checking for suspicious ELF binaries', \&check_if_file_is_binary);

    logit("Checking roots bash_history for tampering");
    run_with_spinner('Checking if root bash history has been tampered with', \&check_history);

    logit("Checking for open files that have been deleted");
    run_with_spinner('Checking for open files that may have been deleted', \&check_lsof_deleted);

    logit("Checking /etc/ld.so.preload for compromised library");
    run_with_spinner('Checking /etc/ld.so.preload for compromised libraries', \&check_preload);

    logit("Checking for Loadable Kernel Module rootkits");
    run_with_spinner('Checking for LKM rootkits', \&check_for_lkm_rootkits);

    logit("Checking /dev/shm for scripts and ELF file types");
    run_with_spinner('Checking /dev/shm for binaries that are scripts or ELF filetypes', \&check_dev_shm_for_elf);

    logit("Checking process list for suspicious processes");
    run_with_spinner('Checking process list for suspicious processes', \&check_processes);

    logit("Checking process list for hidden processes");
    run_with_spinner('Checking for hidden processes', \&check_for_hidden_processes);

    logit("Checking Network Connections");
    run_with_spinner('Checking Network Connections', \&check_network_connections);

    logit("Checking for suspicious bitcoin miners");
    run_with_spinner('Checking for suspicious bitcoin miners', \&bitcoin_chk);

    logit("Checking for suspicious mount points") if iam('cptech');
    if ( iam('cptech')) {
        run_with_spinner('Checking for suspicious mount points', \&check_mounts) if iam('cptech');
    }

    logit("Checking reseller ACLs");
    run_with_spinner('Checking reseller ACLs', \&check_resellers_for_all_ACL);

    logit( "Checking if /var/cpanel/authn/api_tokens_v2/whostmgr/root.json is IMMUTABLE");
    run_with_spinner( 'Checking if /var/cpanel/authn/api_tokens_v2/whostmgr/root.json is IMMUTABLE', \&check_apitokens_json);

    logit("Checking api_tokens_log for passwd changes");
    run_with_spinner( 'Checking /usr/local/cpanel/logs/api_tokens_log for passwd changes', \&check_api_tokens_log);

    logit("Obtaining api tokens");
    run_with_spinner( 'Obtaining API Tokens', \&get_api_tokens);

    logit("Checking accounting.log file for forged API tokens");
    run_with_spinner( 'Checking for forged API tokens', \&check_for_forged_tokens);

    logit("Checking /usr/local/cpanel/base/unprotected for PHP backdoors");
    run_with_spinner('Checking for PHP backdoors in unprotected path', \&check_for_unprotected_backdoors);

    logit("Checking for miscellaneous compromises");
    run_with_spinner('Checking for miscellaneous compromises', \&misc_checks);

    logit("Checking for modules wiithin ChangePasswd folder");
    run_with_spinner('Checking for modules within ChangePasswd folder', \&check_changepasswd_modules);

    logit("Checking Binary Headers (using hexdump -C)");
    run_with_spinner('Checking Binary Headers', \&check_binaries_for_shell);

    logit("Checking Apache Modules (owned by RPM)");
    run_with_spinner('Checking Apache modules', \&check_apache_modules);

    logit("Checking sshd_config");
    run_with_spinner('Checking for sshd_config', \&check_sshd_config);

    logit("Checking vm.nr.hugepages value");
    run_with_spinner('Checking vm.nr.hugepages in /proc/sys/vm', \&check_proc_sys_vm);

    logit("Checking for modified/hacked ssh");
    run_with_spinner('Checking for modified/hacked SSH', \&check_ssh);

    logit("Checking /root/.bash_history for TTY shell spawns");
    run_with_spinner('Checking /root/.bash_history for TTY shell spawns', \&check_for_TTY_shell_spawns);


    logit("Checking /root/.bash_history for anomalies");
    run_with_spinner('Checking /root/.bash_history for anomalies', \&check_roots_history);

    logit("Checking /etc/sudoers file");
    run_with_spinner( 'Checking for non-root users with elevated (ALL) privileges in /etc/sudoers file', \&check_sudoers_file);

    logit("Checking for spam sending script in /tmp");
    run_with_spinner('Checking for spam sending script in /tmp', \&spamscriptchk);

    logit("Checking for root owned spam sending directory under /usr/local/share/. /ita/");
    run_with_spinner('Checking for root owned spam sending directory under /usr/local/share/. /ita/', \&check_for_ita_perl_hack);

    logit("Checking user level crons");
    run_with_spinner('Checking user level crons for suspicious entries', \&user_crons);

    logit("Checking for ransomwareEXX");
    run_with_spinner('Checking for ransomwareEXX', \&check_for_ransomwareEXX);

    logit("Checking kernel status") unless( $skipkernel );
    run_with_spinner('Checking kernel status', \&check_kernel_updates) unless( $skipkernel );

    logit("Checking running kernel for various kernel CVE's (Copy/Fail, DirtyFrag, Fragnesia)");
    run_with_spinner('Checking running kernel for various kernel CVE\'s (Copy/Fail, DirtyFrag, Fragnesa)', \&check_for_kernelhacks);

    logit("Checking for suspicious MySQL users including Super privileges");
    run_with_spinner( 'Checking for suspicious MySQL users (Including Super privileges)', \&check_for_Super_privs);

    logit("Checking for suspicious mysqlbackups_user");
    run_with_spinner( 'Checking for suspicious mysqlbackups_user', \&check_for_mysqlbackups_user);

    logit("Checking for non-owned files/libraries");
    run_with_spinner('Checking for unowned files/libraries', \&check_lib);

    logit("Checking for suspicious users under /etc");
    run_with_spinner('Checking for suspicious users under /etc', \&check_etc_files);

    logit("Checking for suspicious Email Filters");
    run_with_spinner('Checking for suspicious Email Filters', \&check_email_filters);

    if ( $full or $hashscan ) {
        run_with_spinner('Additional Check for system files against known hashes', \&hash_scan);
    }
    if ( $full or $symlink ) {
        logit("Checking for symlink hacks");
        run_with_spinner( 'Additional check for symlink hacks', \&check_for_symlinks );
    }
    if ( $full or $shadow ) {
        logit("Checking for shadow.roottn.bak hacks");
        run_with_spinner( 'Additional check for shadow.roottn.bak hacks', \&chk_shadow_hack );
    }
    if ( $full ) {
        unless( $skipauthchk ) {
            logit("Checking for infected openssh config files");
            run_with_spinner( 'Additional check for infected openssh backdoors', \&check_auth_keys_for_commands );
        }
    }
    if ( $full ) {
        logit("Additional check for Log4JShell hack attempts in log files");
        run_with_spinner( 'Additional check for Log4JShell hack attempts in log files', \&check_for_log4JShell_attempts );
    }
    if ( $full ) {
        logit("[ Additional check for infections using YARA rules ]");
        run_with_spinner( 'Additional check for infections using YARA rules', \&yara_scan_server );
    }

    print_normal(' ');
    print_header( GREEN 'Looking for recommendations' );
    print_normal(' ');

    # Checking for recommendations
    logit("Checking for obsolete password hashes");
    run_with_spinner('Checking for obsolete password hashes in /etc/shadow', \&check_for_obsolete_shadow_hashes);

    logit("Comparing hashes in /etc/shells to /sbin/nologin");
    run_with_spinner('Comparing hashes in /etc/shells to /sbin/nologin', \&compare_hash_of_shells);

    logit("Checking if updates are enabled");
    run_with_spinner('Checking if updates are enabled', \&check_cpupdate_conf);

    logit("Checking if Two-Factor Authentication is enabled");
    run_with_spinner('Checking for Two-Factor Authentication', \&check_2FA_enabled);

    logit("Checking login_access Tweak Setting");
    run_with_spinner('Checking login_access Tweak Setting', \&check_account_login_access);

    logit("Checking for accesshash");
    run_with_spinner('Checking for accesshash', \&check_for_accesshash);

    logit("Checking if SymLinkProtection is enabled");
    run_with_spinner('Checking if SymLinkProtection is enabled', \&check_if_symlink_protect_on);

    logit("Checking setting of Cookie IP Validation");
    run_with_spinner('Checking setting of Cookie IP Validation', \&check_cookieipvalidation);

    logit("Checking setting of X-Frame/X-Content Type headers with cpsrvd");
    run_with_spinner( 'Checking setting of X-Frame/X-Content Type headers with cpsrvd', \&check_xframe_content_headers);

    logit("Checking for deprecated plugins");
    run_with_spinner('Checking for deprecated plugins/modules', \&check_for_deprecated);

    print "\n";
    logit("Gathering IP address that logged on as root successfully");
    get_last_logins_WHM("root");
    get_session_logins("root:");
    get_whm_terminal_logins("root");
    get_last_logins_SSH("root");
    check_secure_log("root");
    get_user_pass_changes("root");

    push( @INFO, CYAN "\nDo you recognize the above IP addresses? If not, then further investigation should be performed\nby a qualified security specialist.");

    print_header('[ cPanel Security Investigator Complete! ]');
    logit( 'cPanel Security Investigator Complete!' );
    print_header('[ CSI Summary ]');
    print_normal('');
    dump_summary();
}

sub yara_scan_server {
    my $yara_available = check_for_yara();
    if ($yara_available) {
        my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/csi_rules.yara');
        my $ua = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
        my $res       = $ua->get($url);
        my $yara_data = $res->decoded_content;
        my @yara_data = split /\n/, $yara_data;
        open( my $yarafile_fh, '>:encoding(UTF-8)', "$csidir/csi_rules.yara" ) or die("Cannot create $csidir/csi_rules.yara: $!\n");
        foreach my $yara_line (@yara_data) {
            chomp($yara_line);
            print $yarafile_fh $yara_line . "\n";
        }
        close($yarafile_fh);
        my @dirs = qw( /bin /boot /etc /lib /lib64 /opt /root /sbin /tmp /usr );
        my %cpconf = get_conf($CPANEL_CONFIG_FILE);
        if ( Cpanel::IONice::ionice( 'best-effort', exists $cpconf{'ionice_log_processing'} ? $cpconf{'ionice_log_processing'} : 6)) {
            setpriority( 0, 0, 19 );
        }
        for my $dir (@dirs) {
            chomp($dir);
            next unless -d $dir;
            my $results = run_quiet( 0, 'yara', '-fwNr', "$csidir/csi_rules.yara", "$dir" );
            my @results   = split /\n/, $results;
            my $resultcnt = @results;
            if ( $resultcnt > 0 ) {
                my $showHeader = 0;
                foreach my $yara_result (@results) {
                    chomp($yara_result);
                    next if ( $yara_result =~ m{.yar|.yara|CSI|rfxn|.hdb|.ndb|csi.pl|modsec_vendor_configs|access_log|swpDSK} );
                    my ( $triggered_rule, $triggered_file ) = ( split( '\s+', $yara_result ) );
                    my $ignore = _ignore( $triggered_rule, $triggered_file );
                    next unless( $ignore );
                    push @SUMMARY, "> A Yara scan found some suspicious files..." unless ( $showHeader );
                    $showHeader = 1;
                    push @SUMMARY, expand( "\t\\_ Rule Triggered: " . CYAN $triggered_rule . YELLOW " in the file: " . MAGENTA $triggered_file ) unless ( $triggered_file =~ m/\.yar|\.yara|CSI|rfxn|\.hdb|\.ndb|\/usr\/swpDSK|csi.pl/ );
                }
            }
        }
    }
}

sub check_previous_scans {
    print_info("CSI version: $version");
    print_status('Running in debug mode - Extrenuous output will be present') if ( $debug );
    logit('Running in debug mode') if ( $debug );
    if ( $overwrite ) {
        unlink( "$csidir/csi.log" );
        return;
    }
    print_status('Checking for a previous run of CSI');
    if ( -d $csidir ) {
        chomp( my $date = run_quiet( 0, 'date', "+%Y-%m-%d-%H:%M:%S" ) );
        print_info("Existing $csidir is present, moving to $csidir-$date");
        rename "$csidir", "$csidir-$date";
        mkdir( "$csidir", 0755 );
        logit( "Previous CSI directory found, backed up to $csidir-$date and created a new one" );
    }
    return;
}

sub check_webtemplates_for_hack_page {
    my $dir='/var/cpanel/webtemplates/root/english';
    return unless( -d $dir );
    opendir my $dh, $dir;
    my @templatefiles = readdir($dh);
    closedir $dh;
    my $showHeader=0;
    foreach my $file(@templatefiles) {
        chomp($file);
        next if $file eq "." or $file eq "..";
        my $isHacked=run_quiet( 0, 'grep', '-i', 'hack', "$dir/$file" );
        if ( $isHacked ) {
            push @SUMMARY, "> Web template file under: " . CYAN "$dir" . YELLOW " might contain a hack page." unless( $showHeader );
            $showHeader=1;
            push @SUMMARY, MAGENTA "\t\\_ $file";
        }
    }
}

sub check_for_forged_tokens {
    my $strict_uuid = qr/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/;
    my $uuid_like = qr/[a-zA-Z0-9]{4,10}-[a-zA-Z0-9]{2,6}-[a-zA-Z0-9]{2,6}-[a-zA-Z0-9]{2,6}-[a-zA-Z0-9]{6,14}/;
    my $showHeader = 0;
    if ( open( my $accounting_fh, '<', '/var/cpanel/accounting.log' ) ) {
        while (<$accounting_fh>) {
            chomp;
            next unless ( $_ =~ m/CREATEAPITOKEN|REVOKEAPITOKEN/ );
            my @fields = split(/:/, $_);
            my $token_name = $fields[-1] // '';
            next unless ( $token_name =~ $uuid_like );
            next if ( $token_name =~ $strict_uuid );
            push @SUMMARY, "> Found possibly forged API tokens in /var/cpanel/accounting.log file:" unless ( $showHeader );
            if ( iam( 'cptech' ) ) {
                push @SUMMARY, expand( MAGENTA "\t\\_ All Analysts, please update SEC-75951 if applicable.") unless( $showHeader );
            }
            $showHeader = 1;
            push @SUMMARY, expand( CYAN "\t\\_ $_" );
            my $list_tokensJSON = get_whmapi1( 'api_token_list' );
            for my $token_hr ( values %{ $list_tokensJSON->{data}->{tokens} // {} } ) {
                push @SUMMARY, expand( RED "\t\\_ is still ACTIVE! [ whmapi1 api_token_list | grep 'name: $token_hr->{name}' ]" ) if ( $_ =~ m/$token_hr->{'name'}/ );
            }
        }
    }
    # Check /var/spool/user_notifications/root/history for Full-access API token
    my $notify_full_access_tokens = run_quiet( 0, 'find', "/var/cpanel/user_notifications/root", '-iname', '*Full-access API token*' );
    my @notify_full_access_tokens = split /\n/, $notify_full_access_tokens;
    return unless( @notify_full_access_tokens );
    push @SUMMARY, "> Found the following Full-access API token notifications for " . MAGENTA "root" . YELLOW ":";
    foreach my $line(@notify_full_access_tokens) {
        my ($dataline)=(split /\//, $line)[6];
        my ($timestamp)=(split /_/, $dataline)[0];
        $dataline =~ s/\Q$timestamp\E\_//;
        $dataline =~ s/\.eml//;
        my $date = scalar localtime $timestamp;
        chomp($date);
        push @SUMMARY, expand( CYAN "\t\\_ [ " . GREEN $date . CYAN " ] - $dataline" );
    }
}

sub check_kernel_updates {
    my $envtype = Cpanel::OSSys::Env::get_envtype();
    return if ( $envtype =~ m/lxc|viruozzo|vzcontainer/ );
    my $KernelStatus = Cpanel::Kernel::Status::kernel_status();
    if ( $KernelStatus->{has_kernelcare} ) {
        my $kcare_uname_r;
        my $kcare_uname_rJSON = Cpanel::SafeRun::Timed::timedsaferun( 4, 'kcarectl', '--patch-info', '--json' );
        my $kcare_output = eval { decode_json($kcare_uname_rJSON) };

        if ( ref $kcare_output eq 'HASH' && defined $kcare_output->{'effective-release'} ) {
            $kcare_uname_r = $kcare_output->{'effective-release'};
        }
        else {
            $kcare_uname_r = Cpanel::SafeRun::Timed::timedsaferun( 4, 'kcare-uname', '-r' );
        }
        chomp($kcare_uname_r);
        my ( $running_hl, $boot_hl ) = highlight_version_diff(
            $kcare_uname_r,
            $KernelStatus->{boot_version},
    );
        if ( $kcare_uname_r ne $KernelStatus->{boot_version} ) {
            push @SUMMARY, "> KernelCare installed but running kernel version does not match boot version (contact OS provider):";
            push @SUMMARY, expand( CYAN "\t \\_ Running Version: [ " . $running_hl . " ]" );
            push @SUMMARY, expand( CYAN "\t \\_ Boot Version:    [ " . $boot_hl . " ]" );
        }
    }
    else {
        my ( $running_hl, $boot_hl ) = highlight_version_diff(
            $KernelStatus->{running_version},
            $KernelStatus->{boot_version},
        );
        if ( $KernelStatus->{reboot_required} ) {
            push @RECOMMENDATIONS, "> Running kernel version does not match boot version (a reboot is required)";
            push @RECOMMENDATIONS, expand( CYAN "\t \\_ Running Version: [ " . $running_hl . " ]" );
            push @RECOMMENDATIONS, expand( CYAN "\t \\_ Boot Version:    [ " . $boot_hl . " ]" );
        }
    }
}

sub highlight_version_diff {
    my ( $a, $b ) = @_;

    my $min_len = length($a) < length($b) ? length($a) : length($b);

    # Find how many leading characters match
    my $prefix_len = 0;
    while ( $prefix_len < $min_len
        && substr( $a, $prefix_len, 1 ) eq substr( $b, $prefix_len, 1 ) )
    {
        $prefix_len++;
    }

    # Find how many trailing characters match (without re-consuming the prefix)
    my $suffix_len = 0;
    while ( $suffix_len < ( $min_len - $prefix_len )
        && substr( $a, length($a) - 1 - $suffix_len, 1 ) eq substr( $b, length($b) - 1 - $suffix_len, 1 ) )
    {
        $suffix_len++;
    }

    my $a_prefix = substr( $a, 0, $prefix_len );
    my $a_mid    = substr( $a, $prefix_len, length($a) - $prefix_len - $suffix_len );
    my $a_suffix = substr( $a, length($a) - $suffix_len );

    my $b_prefix = substr( $b, 0, $prefix_len );
    my $b_mid    = substr( $b, $prefix_len, length($b) - $prefix_len - $suffix_len );
    my $b_suffix = substr( $b, length($b) - $suffix_len );

    my $a_highlighted = BRIGHT_CYAN($a_prefix) . RED ON_BRIGHT_YELLOW($a_mid) . BRIGHT_CYAN($a_suffix);
    my $b_highlighted = BRIGHT_CYAN($b_prefix) . RED ON_BRIGHT_YELLOW($b_mid) . BRIGHT_CYAN($b_suffix);

    return ( $a_highlighted, $b_highlighted );
}

sub check_for_hidden_keyutils {
    # Ebury and similar LD_PRELOAD-based userland rootkits hide their own
    # files by hooking libc's getdents64()/readdir() wrapper functions,
    # so an ordinary directory listing - ls, find, or even this script's
    # own opendir()/readdir() calls elsewhere - can silently omit the
    # rootkit's files. strace -v decodes the raw dirent struct the
    # KERNEL actually returned for the getdents64 syscall, captured at
    # the ptrace syscall boundary BEFORE any userspace hook in the
    # traced process gets a chance to filter it - so it sees the real,
    # complete listing even when a hook is actively hiding files from
    # every other method this script uses.
    #
    # Note: -v is required for this to work. Without it, strace's own
    # trace line for getdents64 just prints an abbreviated "/* N
    # entries */" with no filenames at all - any name that appears to
    # "work" without -v is coming from the traced command's own
    # (potentially already-filtered) stdout, not from strace bypassing
    # anything.
    return unless has_command('strace') && has_command('ls');

    # Filenames already confirmed to be malicious Ebury/keyutils
    # variants (see suspicious_files.txt). Matched as a basename against
    # whatever strace reveals inside each directory checked below.
    my %known_bad_names = map { $_ => 1 } qw(
        libkeyutils-1.2.so.0
        libkeyutils-1.2.so.2
        libkeyutils.so.1.10.2
        libkeyutils.so.1.3.0
        libkeyutils.so.1.3.2
        libkeyutils.so.1.9
        libkeyutils.so.1
        libkeyutils.so.1.5
        libkeyutils.so.1.6.1
    );

    my @dirs = qw( /lib /lib64 /usr/lib /usr/lib64 /lib/tls /lib64/tls /usr/lib/tls /usr/lib64/tls /usr/bin /usr/include );
    my $showHeader = 0;

    for my $dir (@dirs) {
        next unless -d $dir;

        # The real, unfiltered directory listing, bypassing any
        # getdents64-hooking rootkit that might be hiding entries from
        # ordinary readdir()-based tools.
        my $strace_out = run_quiet( 10, 'strace', '-v', '-f', '-e', 'trace=getdents64', '-s', '4096', 'ls', '-A', $dir );
        next unless defined $strace_out && length $strace_out;

        my %seen_in_strace;
        while ( $strace_out =~ /d_name="([^"]+)"/g ) {
            my $name = $1;
            next if $name eq '.' || $name eq '..';
            next unless $name =~ /keyutils/;
            $seen_in_strace{$name} = 1;
        }
        next unless %seen_in_strace;
        my %seen_normally;
        if ( opendir( my $dh, $dir ) ) {
            %seen_normally = map { $_ => 1 } readdir($dh);
            closedir($dh);
        }

        for my $name ( sort keys %seen_in_strace ) {
            my $fullpath     = "$dir/$name";
            my $is_hidden    = !$seen_normally{$name};
            my $is_known_bad = $known_bad_names{$name};
            next unless $is_hidden || $is_known_bad;

            push @SUMMARY, "> Possible Ebury/keyutils rootkit artifact detected" unless ($showHeader);
            $showHeader = 1;

            if ($is_hidden) {
                push @SUMMARY, expand( RED "\t\\_ $fullpath is INVISIBLE to this script's own directory listing but was found via strace -v -e trace=getdents64 - a strong, direct indicator of an active syscall-hooking rootkit (this is exactly how Ebury hides its files)." );
            }
            if ($is_known_bad) {
                push @SUMMARY, expand( CYAN "\t\\_ $fullpath matches a filename already confirmed to be a malicious libkeyutils variant." );
            }
        }
    }

    return;
}

sub check_logfiles {
    my $apachelogpath;
    $apachelogpath = "/var/log/apache2";
    chomp($apachelogpath);
    if ( !-d $apachelogpath ) {
        push @SUMMARY, "> $apachelogpath directory is not present";
    }
    foreach my $log (@logfiles) {
        if ( !-f $log ) {
            push @SUMMARY, "> Log file $log is missing or not a regular file";
        }
        elsif ( -z $log ) {

        # Check if journal logging is enabled.  If so, these may be empty on purpose.
            my $HasJournalLogging = "";
            if ( -e "/run/systemd/journal/syslog" ) {
                $HasJournalLogging =
                  " [ Might be configured to use imJournal ]";
            }
            push @SUMMARY,
              "> Log file $log exists, but is empty $HasJournalLogging";
        }
        # grep for suspicious strings within logfiles.
        my @susp_strings=qw( vmwfxs );
        foreach my $string(@susp_strings) {
            my $found=run_quiet( 0, 'grep', $string, $log );
            push @SUMMARY, "> Found suspicious string ( " . RED $string . YELLOW " ) in " . CYAN $log . YELLOW " file" if ( $found );
        }
    }
}

sub check_index {
    if ( -f '/tmp/index.htm' or -f '/tmp/index.html' ) {
        push @SUMMARY, '> Index file found in /tmp';
    }
}

sub check_history {
    if ( -e '/root/.bash_history' ) {
        if ( -l '/root/.bash_history' ) {
            my $result = run_quiet( 0, 'ls', '-la', '/root/.bash_history' );
            push @SUMMARY, "> /root/.bash_history is a symlink, $result";
        }

        my $attr          = isImmutable("/root/.bash_history");
        my $lcisImmutable = "";
        if ($attr) {
            push @SUMMARY, "> /root/.bash_history is set to " . CYAN "[ IMMUTABLE ]";
        }
        if ( !-s '/root/.bash_history' and !-l '/root/.bash_history' ) {
            push @SUMMARY, "> /root/.bash_history is a 0 byte file";
        }

        # Load /root/.bash_history into @HISTORY array
        if ( open( my $history_fh, '<', '/root/.bash_history' ) ) {
            @HISTORY = <$history_fh>;
            close($history_fh);
        }
    }
    else {
        push @SUMMARY,
"> /root/.bash_history is not present, this indicates possible root-level compromise";
    }
}

sub check_2FA_enabled {
    my $resultJSON = get_whmapi1('twofactorauth_policy_status');
    if ( !$resultJSON->{data}->{is_enabled} ) {

        push @RECOMMENDATIONS,
"> Two-Factor Authentication Policy is disabled - Consider enabling this.";
        return;
    }
}

sub check_account_login_access {
    my $resultJSON =
      get_whmapi1( 'get_tweaksetting', 'key=account_login_access' );
    if ( $resultJSON->{data}->{tweaksetting}->{value} =~ m/owner|owner_root/ ) {
        push @RECOMMENDATIONS,
          "> Consider changing Accounts that can access cPanel user account to "
          . CYAN "cPanel User Only.";
    }
}

sub check_uids {
    my @baduids;
    while ( my ( $user, $pass, $uid, $gid, $group, $home, $shell ) =
        getpwent() )
    {
        if ( $uid == 0 && $user ne 'root' ) {
            push( @baduids, $user );
        }
        if ( $user eq 'firefart' ) {
            push @SUMMARY,
"> firefart user found [Possible DirtyCow root-level compromise].";
        }
        if ( $user eq 'sftp' ) {
            push @SUMMARY,
              "> sftp user found [Possible HiddenWasp root-level compromise].";
        }
    }
    endpwent();
    if (@baduids) {
        push @SUMMARY, '> Users with UID of 0 detected:';
        foreach (@baduids) {
            push( @SUMMARY, expand( CYAN "\t \\_ " . $_ ) );
            get_last_logins_WHM($_);
            get_session_logins($_ . ':');
            get_whm_terminal_logins($_);
            get_last_logins_SSH($_);
            check_secure_log($_);
            get_user_pass_changes($_);
        }
    }
}

sub check_for_TTY_shell_spawns {
    my $histline;
    foreach $histline (@HISTORY) {
        chomp($histline);
        if ( $histline =~
m/pty.spawn("\/bin\/sh")|pty.spawn\("\/bin\/bash"\)|os.system\('\/bin\/bash'\)|os.system\('\/bin\/sh'\)|\/bin\/sh -i|\/bin\/bash -i|cpuminer-gr-avx2/
          )
        {
            push( @SUMMARY,
"> Found evidence in /root/.bash_history of a possible TTY shell being spawned"
            );
            push( @SUMMARY, expand( "\t \\_ $histline\n" ) );
        }
    }
}

sub check_roots_history {
    my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/suspicious_history.txt');
    my $ua  = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res = $ua->get($url);
    my $susp_history  = $res->decoded_content;
    my @susp_history  = split /\n/, $susp_history;
    my $showHeader = 0;
    foreach my $suspicious_history (@susp_history) {
        chomp($suspicious_history);
        my $found = grep { /\Q$suspicious_history\E/ } @HISTORY;
        if ( $found ) {
            push( @SUMMARY, "> Suspicious entries found in /root/.bash_history" ) unless( $showHeader );
            $showHeader=1;
            push( @SUMMARY, expand( CYAN "\t\\_ $suspicious_history" ) );
        }
    }
}

sub check_processes {
    my %suspicious_patterns = (
        cryptominers => [
            qr/xmrig/i, qr/cpuminer/i, qr/minerd/i, qr/ccminer/i,
            qr/nheqminer/i, qr/ethminer/i, qr/bfgminer/i, qr/stratum/i,
            qr/pool\.mine/i, qr/coin/i, qr/monero/i, qr/cryptonight/i,
        ],
        backdoors => [
            qr/shell\.backdoor/i, qr/backconnect/i, qr/bind_shell/i,
            qr/reverse_shell/i, qr/perl.*-e.*socket/i, qr/python.*socket.*bind/i,
            qr/bash.*-i.*>&.*\/dev\/tcp/i, qr/pty_spawn/i, qr/meterpreter/i,
        ],
        remote_access => [
            qr/ncat.*-e/i, qr/netcat.*-e/i, qr/socat.*exec/i,
        ],
        scanners => [
            qr/masscan/i, qr/zmap/i, qr/nmap.*-sS/i, qr/nmap.*-sT/i,
        ],
        suspicious_binary_names => [
            qr/^\.\w{1,4}$/, qr/^sshd$/,
        ],
    );
    my $headerPrint = 0;
    for my $line ( @process_list ) {
        for my $type (keys %suspicious_patterns) {
            for my $re (@{$suspicious_patterns{$type}}) {
                if ($line =~ $re) {
                    my $pid = (split /\s+/, $line)[1];
                    push @SUMMARY, "> The following suspicious process was found (please verify)" unless ( $headerPrint == 1 );
                    $headerPrint = 1;
                    push @SUMMARY, expand( "\t\\_ " . { type => 'HIGH', category => $type, line => $line, pid => $pid  } );
                }
            }
        }
    }

    my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/suspicious_procs.txt');
    my $ua  = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res = $ua->get($url);
    my $susp_procs  = $res->decoded_content;
    my @susp_procs  = split /\n/, $susp_procs;
    foreach my $suspicious_process (@susp_procs) {
        chomp($suspicious_process);
        next if ( _ignore_susp_proc( $suspicious_process ) );
        foreach my $line(@process_list) {
            chomp($line);

            if ( $line =~ m/\b\Q$suspicious_process\E\b/ ) {
                my ( $u, $p, $c ) = (split /\s+/, $line );
                my ( $a1,$a2,$a3,$a4,$a5,$a6,$a7 ) = (split( /\s+/, $line ))[3,4,5,6,7,8,9];
                my $a = $a1 . " " . $a2 . " " . $a3 . " " . $a4 . " " . $a5 . " " . $a6 . " " . $a7;
                push @SUMMARY, CYAN expand( "\t\\_ Found suspicious process " . YELLOW $suspicious_process . CYAN " running" );
                push @SUMMARY, "\t\\_ " . MAGENTA "User: " . YELLOW $u . MAGENTA " / Pid: " . YELLOW $p . MAGENTA " / Command: " . YELLOW $c . MAGENTA " / Arguments: " . YELLOW $a;
                my $proclink = '/proc/' . $p . '/exe';
                if ( -l $proclink && readlink( $proclink ) ) {
                    push @SUMMARY, "\t\\_ " . YELLOW $proclink . " -> " . RED readlink($proclink) . CYAN "  - Checking this binary at VirusTotal.com";
                    vtlink(readlink( $proclink ));
                }
            }
        }
    }
    return;
}

sub check_network_connections {
    my @ss_out = `ss -tulnp 2>/dev/null`;
    for my $line (@ss_out) {
        chomp $line;
        next unless $line =~ /LISTEN/i;
        if ($line =~ /0\.0\.0\.0:(\d+)/ || $line =~ /:::(\d+)/) {
            my $port = $1;
            my %suspicious_ports = (
                1234 => 'Possible malware',
                1880 => 'Node-RED',
                4444 => 'Metasploit default listener / Malicous NPM Package',
                5555 => 'Android ADB / backdoor',
                5822 => 'Possible malware',
                6666 => 'IRC bot / backdoor',
                6667 => 'IRC bot / backdoor',
                6668 => 'IRC bot / backdoor',
                6669 => 'IRC bot / backdoor',
                7853 => 'Stealthy Linux Rootkit',
                8816 => 'Possible malware',
                8888 => 'Possible malware / Malicous NPM Package',
                19837 => 'Possible GoMir/BirdTroy/DriveTroy malware',
                25905 => 'Possible malware',
                31337 => 'Back Orifice / backdoor',
                44445 => 'WebShell backdoor',

                27444 => 'Trinoo trojan',
                27665 => 'Trinoo trojan',
                61091 => 'Possible malware',
                65130 => 'Possible malware',
                65439 => 'Possible malware',
                65506 => 'Possible backdoor',
            );
            if (exists $suspicious_ports{$port}) {
                push @SUMMARY, "> Found a suspicious port [ $port ] listening $suspicious_ports{$port}";
            }
        }
    }
    # Look for unexpected outbound network connections (ESTABLISHED)
    my $all_ss_output = run_quiet( 0, 'ss', '-tunap' );
    my @all_ss_output = split /\n/, $all_ss_output;
    my $showHeader=0;
    for my $ss (@all_ss_output) {
        next unless( $ss =~ m/ESTABLISHED/ );
        push( @SUMMARY, "> Found possible unexpected outbound network connection" ) unless( $showHeader );
        $showHeader=1;
        push( @SUMMARY, "\t\\_ $ss" );
    }
}

sub check_for_hidden_processes {
    my $showHeader=0;
    my @ps_visible = `ps -eo pid 2>/dev/null`;
    my %visible;
    for my $line (@ps_visible) {
        my $pid = (split ' ', $line)[0];
        next unless defined $pid && $pid =~ /^\d+$/;
        $visible{$pid} = 1;
    }
    my @proc_dirs;
    if (opendir my $dh, '/proc') {
        @proc_dirs = grep { /^\d+$/ } readdir $dh;
        closedir $dh;
    }
    my @hidden;
    for my $pid (@proc_dirs) {
        next if $pid == $$;
        next if $visible{$pid};
        my $cmdline;
        if (open my $fh, '<', "/proc/$pid/cmdline") {
            local $/;
            $cmdline = <$fh>;
            close $fh;
        }
        $cmdline =~ tr/\0/ / if defined $cmdline;
        my $comm    = `cat /proc/$pid/comm 2>/dev/null`;
        chomp $comm;
        next unless $cmdline || $comm;
        push @hidden, "cmdline: $cmdline / comm: $comm / PID: $pid";
    }
    if (@hidden > 0) {
        push @SUMMARY, "> Found possible hidden process" unless( $showHeader);
        $showHeader=1;
        foreach my $hidden(@hidden) {
            chomp($hidden);
            push @SUMMARY, expand( "\t\\_ $hidden");
        }
    }
}

sub _ignore_susp_proc {
    my $tcProc = shift;
    return 1 if ( $tcProc =~ m{log4j} && -e '/usr/bin/log4j-cve-2021-44228-hotpatch' );
    return 1 if ( $tcProc =~ m{log4j} && -d '/home/cpanelsolr/server/lib/ext/' );
    return 0;
}

sub bitcoin_chk {
    my @cronlist = glob(q{ /var/spool/cron/* /var/spool/cron/crontabs/* });
    my $xmrig_cron;
    foreach my $cronfile (@cronlist) {
        chomp($cronfile);
        $xmrig_cron =
          run_quiet( 0, 'grep', '-srl', '.xmr',
            $cronfile );
        chomp($xmrig_cron);
        if ($xmrig_cron) {
            push @SUMMARY, "> Found suspicious data in: "
              . CYAN $xmrig_cron;
        }
    }
    if ( has_command('netstat') ) {
        my $xm2sg_socket = run_quiet( 0, 'netstat', '-plant' );
        my @xm2sg_socket = split /\n/, $xm2sg_socket;
        if ( grep { /xm2sg/ } @xm2sg_socket ) {
            push @SUMMARY,
              "> Found evidence of possible bitcoin miner via "
              . CYAN "netstat -plant | grep 'xm2sg'";
        }
    }
}

sub get_process_list {
    my $continue = has_ps_command();
    return unless ($continue);
    return split /\n/,
      run_quiet( 0, 'ps', '--no-header', '--width=1000', 'axwwwf', '-o', 'user,pid,args' );
}

sub check_ssh {
    my @ssh_errors;
    my $ssh_verify;
    my $keyutils_verify;
    my $name;
    return unless my $rpms = get_rpm_href();
    my @openssh_pkgs = grep { /^openssh*/ } keys(%{$rpms} );
    my @keyutillibs_pkgs = grep { /^(libkeyutils1|keyutils-libs)/ } keys(%{$rpms} );
    foreach my $rpm (@openssh_pkgs) {
        chomp($rpm);
        $ssh_verify = run_quiet( 0, 'dpkg', '--verify', $rpm ) unless( $distro ne 'ubuntu' );
        $ssh_verify = run_quiet( 0, 'rpm', '--verify', $rpm ) unless( $distro eq 'ubuntu' );
        my @ssh_verify = split /\n/, $ssh_verify;
        my $showHeader = 0;
        foreach my $ssh_verify( @ssh_verify ) {
            next if( grep { m{ssh_config|sshd_config|pam.d|/usr/libexec/openssh/ssh-keysign|/usr/bin/ssh-agent|.build-id} } $ssh_verify );
            push( @ssh_errors, MAGENTA "RPM verification on $rpm failed for the following:" ) unless( $showHeader );;
            $showHeader = 1;
            push( @ssh_errors, expand( $ssh_verify ) ) unless( $distro eq 'ubuntu');
        }
    }
    foreach my $rpm (@keyutillibs_pkgs) {
        chomp($rpm);
        $keyutils_verify = run_quiet( 0, 'dpkg', '--verify', $rpm ) unless( $distro ne 'ubuntu' );
        $keyutils_verify = run_quiet( 0, 'rpm', '--verify', $rpm ) unless( $distro eq 'ubuntu' );
        my @keyutils_verify = split /\n/, $keyutils_verify;
        my $showHeader = 0;
        foreach my $keyutils_verify( @keyutils_verify ) {
            next if( grep { m{.build-id} } $keyutils_verify );
            push( @ssh_errors, " RPM verification on keyutils-libs failed:\n" ) unless( $showHeader );
            $showHeader = 1;
            push( @ssh_errors, " $keyutils_verify" ) unless( $distro eq 'ubuntu');
            if ( -e '/var/log/prelink/prelink.log' ) {
                push( @SUMMARY, "Note: /var/log/prelink/prelink.log file found. Might be OK if the keyutils-libs RPM was prelinked.");
                push( @SUMMARY, "If in doubt, this should be thoroughly checked by a security professional.");
            }
        }
    }
    my $sshd_process_found = 0;
    for my $process (@process_list) {
        next unless( $process =~ m{sshd: root@} );
        next unless( ! $process =~ m{pts|priv} );
        push( @ssh_errors, " Suspicious SSH process(es) found [could be sftpd which would be OK]:");
    }

    my @SSHRPMs;
    @SSHRPMs = qw( openssh-server openssh-client ) unless( $distro ne 'ubuntu' );
    @SSHRPMs = qw( openssh-server openssh-clients openssh ) unless( $distro eq 'ubuntu' );
    my $SSHRPM;
    my $ssh_error_cnt = 0;
    my ( $rpmVendor, $rpmBuildHost, $rpmSignature );
    foreach $SSHRPM (@SSHRPMs) {
        if ( $distro eq "ubuntu" ) {
            for my $name ( keys %{$rpms} ) {
                foreach my $rpm_ref ( @{ $rpms->{$name} } ) {
                    next unless( $name eq $SSHRPM );
                    $ssh_error_cnt++ unless ( $rpm_ref->{maintainer} =~ (m/ubuntu|Ubuntu Developers/) );
                    $ssh_error_cnt++ if ( $rpm_ref->{maintainer} =~ (m/none/) );
                }
            }
            # dpkg-query on Ubuntu does not store Build Host
            # Signature
            if ( open( my $fh, "<", "/varlib/dpkg/info/$SSHRPM.md5sums" ) ) {
                while (<$fh>) {
                    next unless ( $_ =~ m/\/bin\// );
                    my ( $md5hash, $filename1 ) = ( split( /\s+/, $_ ) );
                    my $filename = "/" . $filename1;
                    my ($md5syshash) = ( split( /\s+/, run_quiet( 2, 'md5sum', $filename ) ) )[0];
                    next unless ( $md5syshash ne $md5hash );
                    $ssh_error_cnt++;
                }
                close($fh);
            }
        }
        else {    ## CentOS/CloudLinux/AlmaLinux
            # Vendor/Maintainer, Build Host, Signature
            my $rpmInfo = run_quiet( 0, 'rpm', '-qi', $SSHRPM );
            my @rpmInfo = split /\n/, $rpmInfo;
            foreach my $rpmLine(@rpmInfo) {
                chomp($rpmLine);
                next unless( $rpmLine =~ m{Vendor|Build Host|Signature} );
                $rpmVendor = $rpmLine if( $rpmLine =~ m/Vendor/ );
                $rpmBuildHost = $rpmLine if( $rpmLine =~ m/Build Host/ );
                $rpmSignature = $rpmLine if( $rpmLine =~ m/Signature/ );
            }
            $ssh_error_cnt++ unless ( $rpmVendor =~ (m/CloudLinux|AlmaLinux|CentOS|Red Hat, Inc.|TuxCare/) );
            $ssh_error_cnt++ if ( $rpmVendor =~ (m/none/) );
            $ssh_error_cnt++ unless ( $rpmBuildHost =~ ( m/cloudlinux.com|buildfarm0|centos.org|redhat.com|rockylinux.org|almalinux.org/));
            $ssh_error_cnt++ if ( $rpmBuildHost =~ (m/none/) );
            $ssh_error_cnt++ unless ( $rpmSignature =~ ( m/24c6a8a7f4a80eb5|8c55a6628608cb71|199e2f91fd431d51|51d6647ec21ad6ea|15af5dac6d745a60|d36cb86cb86b3716|702d426d350d275d|2ae81e8aced7258b|d07bf2a08d50eb66/));
            $ssh_error_cnt++ if ( $rpmSignature =~ (m/none/) );
        }
    }
    if ( $ssh_error_cnt > 3 ) {
        push( @ssh_errors, "Either the Vendor, Build Host, or Signature for one of the openssh RPM's does not match a known and suspected value");
        push( @ssh_errors, expand( MAGENTA "Check by running: " . WHITE "rpm -qi openssh-server openssh-clients openssh | egrep 'Vendor|Build Host|Signature'"));
    }

    if (@ssh_errors) {
        push @SUMMARY,
          "> Detected presence of *POSSIBLY* compromised openssh RPM's";
        foreach (@ssh_errors) {
            chomp($_);
            push( @SUMMARY, expand( CYAN "\t\\_ " . $_ ) );
        }
    }
}

sub check_lib {
    my @dirs;
    if ( $distro eq "ubuntu" ) {
        @dirs = qw( /lib64 /usr/lib64 /usr/local/include );
    }
    else {
        @dirs = qw( /lib /lib64 /usr/lib /usr/lib64 /usr/local/include );
    }
    my $dir;
    my @notOwned;
    my $notOwned;
    my $filename;
    my @dumped;
    foreach $dir (@dirs) {
        chomp($dir);
        lstat $dir;
        next if -l $dir;
        opendir( my $dir_fh, $dir ) or next;
        my @DirFiles = readdir($dir_fh);
        closedir($dir_fh);
        if ( $distro eq "ubuntu" ) {
            my $dumped = run_quiet( 0, 'apt-cache', 'dump' );
            @dumped = split /\n/, $dumped;
        }
        foreach $filename (@DirFiles) {
            next if $filename eq "." or $filename eq "..";
            lstat "$dir/$filename";
            next if -d "$dir/$filename" or -l "$dir/$filename";
            my $isELF = check_file_for_elf("$dir/$filename");
            next unless( $isELF );
            if ( $distro eq "ubuntu" ) {
                $notOwned = grep { /\Q$filename\E/ } @dumped;
                if ( !$notOwned ) {
                    push @notOwned, "$dir/$filename";
                }
            }
            else {
                $notOwned = run_quiet( 0, 'rpm', '-qf', "$dir/$filename" );
                next unless( $notOwned =~ m/not owned/ );
                push @notOwned, "$dir/$filename";
            }
        }
    }
    my @to_report;
    my $file;
    foreach $file (@notOwned) {
        chomp($file);
        next
          if $file =~
m{/usr/lib/systemd/system|/lib/modules|/lib/firmware|/usr/lib/vmware-tools|/lib64/xtables|jvm|php|perl5|/usr/lib/ruby|python|golang|fontconfig|/usr/lib/exim|/usr/lib/exim/bin|/usr/lib64/pkcs11|/usr/lib64/setools|/usr/lib64/dovecot/old-stats|/usr/lib64/libdb4};
        my $id = file_report_id($file);
        next if exists $CSI_REPORTED_FILES{$id};
        $CSI_REPORTED_FILES{$id} = 1;
        push @to_report, $file;
    }
    if (@to_report) {
        push @SUMMARY, "> Found library files that are not owned by any package manager";
        push( @SUMMARY, expand( CYAN "\t\\_ " . $_ ) ) for @to_report;
    }
}

sub get_ipcs_hash ($) {
    my ($href) = @_;
    my $header = 0;
    for ( split /\n/,
        run_quiet( 0, 'ipcs', '-m', '-p' ) )
    {
        if ( $header == 0 ) {
            $header = 1 if m/^ shmid \s+ owner \s+ cpid \s+ lpid \s* $/ix;
            next;
        }
        my @ipcs = split( /\s+/, $_, 5 );
        push @{ ${$href}{ $ipcs[1] }{'mp'} },
          {    # Key by owner, type 'mp' (-m -p output)
            'shmid' => $ipcs[0],
            'cpid'  => $ipcs[2],
            'lpid'  => $ipcs[3]
          };
    }
}

sub hash_scan {
    my $known_hashes_ref = { map { lc($_) => 1 } @knownhashes };
    my $serverfiles = run_quiet( 0, "find / -maxdepth 5"
        . " -path /proc -prune"
        . " -o -path /etc/systemd/system -prune"
        . " -o -path /var/lib/mysql -prune"
        . " -o -path /var/cpanel -prune"
        . " -o -path /var/imunify360/cleanup_storage -prune"
        . " -o -path /var/log -prune"
        . " -o -path /var/lve/snapshots -prune"
        . " -o -path /usr/share/cagefs-skeleton -prune"
        . " -o -path /dev -prune"
        . " -o -path /sys -prune"
        . " -o -path /srv -prune"
        . " -o -path /run -prune"
        . " -o -path '/backup*' -prune"
        . " -o -path '/home*' -prune"
        . " -o -print"
    );

    my @serverfiles = split( /\n/, $serverfiles );
    print STDERR '|';

    my @matched_hashes;
    my %files_by_hash;
    for my $file (@serverfiles) {
        chomp $file;
        next if -l $file;
        next if -d $file;
        next unless -f $file;
        my $hash = eval {
            open( my $fh, '<:raw', $file ) or die $!;
            my $sha = Digest::SHA->new(256);
            $sha->addfile($fh);
            close($fh);
            $sha->hexdigest;
        };
        if ($@) {
            next;
        }

        my $key = lc $hash;
        next unless ( $known_hashes_ref->{$key} );
        push @matched_hashes, $key unless ( exists $files_by_hash{$key} );
        push @{ $files_by_hash{$key} }, $file;
    }

    return unless @matched_hashes;

    push @SUMMARY, "> Found a system binary with a known suspicious hash (SHA-256)";
    for my $hash (@matched_hashes) {
        push @SUMMARY,
          expand( "\t\\_ The following files have a known suspicious hash of $hash" );
        push @SUMMARY, expand( "\t\t\\_ File $_" ) for ( @{ $files_by_hash{$hash} } );
    }
}

sub check_for_docker_container_escape {
    if (-f '/.dockerenv' && -f '/proc/1/mountinfo') {
        if (open my $fh, '<', '/proc/1/mountinfo') {
            while (<$fh>) {
                if (m{/docker/overlay|/host_mnt|/var/lib/docker}) {
                    push @SUMMARY, "> Docker Container has host filesystem mounts (possible escape risk)";
                    last;
                }
            }
            close $fh;
        }
    }
}

sub timed_run {
    my ( $timer, @PROGA ) = @_;
    $timer = $timer ? $timer : 25;
    return if ( substr( $PROGA[0], 0, 1 ) eq '/' && !-x $PROGA[0] );
    open( my $save_stderr_fh, '>&STDERR' );
    open( STDERR, '>', '/dev/null' );
    my $output   = "";
    my $complete = 0;
    my $pid;
    my $fh;
    eval {
        local $SIG{'__DIE__'} = 'DEFAULT';
        local $SIG{'ALRM'}    = sub {
            $output = "";
            print RED ON_BLACK "Timeout while executing: "
              . join( ' ', @PROGA ) . "\n";
            die;
        };
        alarm($timer);
        if ( $pid = open( $fh, '-|' ) ) {
            local $/;
            $output = readline($fh);
            close($fh);
        }
        elsif ( defined $pid ) {
            open( STDIN, '<', '/dev/null' );
            exec(@PROGA) or exit 1;
        }
        else {
            warn 'Error while executing: [' . join( ' ', @PROGA ) . ']: ' . $!;
            alarm(0);
            open( STDERR, '>&=' . fileno($save_stderr_fh) );
            return "";
        }
        $complete = 1;
        alarm 0;
    };
    alarm 0;
    if ( !$complete && $pid && $pid > 0 ) {
        kill( 15, $pid );
        sleep(2);
        kill( 9, $pid );
    }
    open( STDERR, '>&=' . fileno($save_stderr_fh) );
    return $output;
}

sub check_preload {
    my $environ_str = run_quiet( 5, 'strings', "/proc/$$/environ" );
    if ( $environ_str =~ m/_PRELOAD/ ) {
        push( @SUMMARY, "> Found _PRELOAD within the environment - Possible root-level compromise.") unless( $environ_str =~ m/MODULES_RUN_QUARANTINE=LD_LIBRARY_PATH LD_PRELOAD/ );
    }
    return unless ( -e ("/etc/ld.so.preload") );
    open( my $fh, '<', '/etc/ld.so.preload' ) or return;
    my $preload_content = do { local $/; <$fh> };
    close( $fh );
    my %preload_signatures = (
        '/usr/lib64/libcrypt.so.1.1.0' => "> Found /usr/lib64/libcrypt.so.1.1.0 in /etc/ld.so.preload - Possible root-level compromise.",
        'libconv.so'                    => "> Found libconv.so in /etc/ld.so.preload - Possible root-level compromise.",
        '/lib64/libs.so'                => "> Found /lib64/libs.so in /etc/ld.so.preload - Possible root-level compromise.",
        'libprocesshider'               => "> Found a libprocesshider.so in /etc/ld.so.preload - Possible root-level compromise.\n\t\\_ ps output and lsof output may not be conclusive.",
        '/opt/injector.so'              => "> Found /opt/injector.so in /etc/ld.so.preload - Possible root-level compromise.",
        'pam_security'                  => "> Found PAM backdoor (QLNX) in /etc/ld.so.preload - Possible root-level compromise.",
    );
    for my $sig ( keys %preload_signatures ) {
        push( @SUMMARY, $preload_signatures{$sig} ) if $preload_content =~ /\Q$sig\E/;
    }
    my @procs = qw( httpd nginx lshttpd php-fpm mysqld sshd cron );
    my $pgrep_out = run_quiet( 5, 'pgrep', '-x', @procs );
    return unless $pgrep_out;
    my @pids = split /\n/, $pgrep_out;
    for my $pid ( @pids[0..4] ) {
        next unless $pid;
        my $env_out = run_quiet( 3, 'cat', "/proc/$pid/environ" );
        if ( $env_out =~ /LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT/ ) {
            push( @SUMMARY, "> Found LD_PRELOAD/LD_LIBRARY_PATH set on system process" );
            last;
        }
    }
}

sub create_summary {
    open( my $CSISUMMARY, '>', "$csidir/summary.txt" ) or die("Cannot create CSI summary file $csidir/summary.txt: $!\n");
    if (@SUMMARY) {
        print $CSISUMMARY BOLD RED "\nWARNINGS\n";
        print $CSISUMMARY "=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=\n";
        foreach (@SUMMARY) {
            print $CSISUMMARY $_, "\n";
        }
    }
    else {
        print $CSISUMMARY BOLD GREEN "> Congratulations, no negative items found!\n\n";
    }
    print $CSISUMMARY
"=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=\n";
    print $CSISUMMARY BOLD CYAN "\nINFORMATIONAL\n";
    if (@INFO) {
        foreach (@INFO) {
            print $CSISUMMARY $_, "\n";
        }
    }
    else {
        print $CSISUMMARY BOLD CYAN "Nothing to report.\n\n";
    }
    print $CSISUMMARY
"=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=\n";
    print $CSISUMMARY "\nRECOMMENDATIONS\n";
    if (@RECOMMENDATIONS) {
        foreach (@RECOMMENDATIONS) {
            print $CSISUMMARY BOLD GREEN $_, "\n";
        }
    }
    else {
        print $CSISUMMARY BOLD CYAN "No recommendations to make.\n\n";
    }
    close($CSISUMMARY);
}

sub dump_summary {
    if ( @SUMMARY == 0 ) {
        print BOLD GREEN "> Congratulations, no negative items found!\n\n" unless( $cron );
    }

    create_summary();
    if (@SUMMARY) {
        print_warn('The following negative items were found:');
        foreach (@SUMMARY) {
            print BOLD YELLOW $_ . "\n" unless( $cron );
        }
        print_normal('');
        print_normal(
'Any negative items should be investigated by your system administrator or a security professional.'
        );
        print_normal(
'If you need a system administrator, one can probably be found by going to https://go.cpanel.net/sysadmin'
        );
        print_normal(
'Note: cPanel, L.L.C. Support cannot assist you with any negative issues found.'
        );
        print_normal('');
    }
    print_separator(
'=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-='
    );
    if (@INFO) {
        print_info('The following is just informational');
        foreach (@INFO) {
            print BOLD YELLOW $_ . "\n" unless( $cron );
        }
    }
    print_separator(
'=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-='
    );
    if (@RECOMMENDATIONS) {
        print_recommendations(
            'You should consider making the following recommendations:');
        foreach (@RECOMMENDATIONS) {
            print BOLD YELLOW $_ . "\n" unless( $cron );
        }
    }
}

sub print_normal {
    my $text = shift;
    print "$text\n" unless( $cron );
}

sub print_normal_chomped {
    my $text = shift;
    print "$text" unless( $cron );
}

sub print_separator {
    my $text = shift;
    print BOLD BLUE "$text\n" unless( $cron );
}

sub print_header {
    my $text = shift;
    print BOLD CYAN "$text\n" unless( $cron );
}

sub print_status {
    my $text = shift;
    print YELLOW "$text\n" unless( $cron );
}

sub print_summary {
    my $text = shift;
    print BOLD YELLOW "$text\n" unless( $cron );
}

sub print_info {
    my $text = shift;
    print BOLD CYAN "[INFORMATIONAL]: $text\n" unless( $cron );
}

sub print_warn {
    my $text = shift;
    print BOLD RED "[WARNING]: $text\n" unless( $cron );
}

sub print_recommendations {
    my $text = shift;
    print BOLD GREEN "[RECOMMENDATIONS]: $text\n" unless( $cron );
}

sub check_for_cdorked_A {
    return unless defined $HTTPD_PATH;
    return unless -f $HTTPD_PATH;
    my $max_bin_size = 10_485_760;
    my $fStat        = stat($HTTPD_PATH);
    my $FileSize     = $fStat->size;
    return if ( $FileSize > $max_bin_size );
    my $has_cdorked = 0;
    my $signature;
    my @apache_bins = ();
    push @apache_bins, $HTTPD_PATH;

    for my $process (@process_list) {
        if ( $process =~ m{ \A root \s+ (\d+) [^\d]+ $HTTPD_PATH }xms ) {
            my $pid          = $1;
            my $proc_pid_exe = "/proc/" . $pid . "/exe";
            if ( -l $proc_pid_exe
                && readlink($proc_pid_exe) =~ m{ \(deleted\) }xms )
            {
                next if ( ( stat($proc_pid_exe) )[7] > $max_bin_size );
                push @apache_bins, $proc_pid_exe;
            }
        }
    }
    for my $check_bin (@apache_bins) {
        my $httpd;
        if ( open my $fh, '<', $check_bin ) {
            local $/;
            $httpd = <$fh>;
            close $fh;
        }
        next if !$httpd;
        if ( $httpd =~ /(open_tty|hangout|ptsname|Qkkbal)/ ) {
            $signature   = $check_bin . ": \"" . $1 . "\"";
            $has_cdorked = 1;
            last;
        }
    }
    if ( $has_cdorked == 1 ) {
        push( @SUMMARY,
            "> [Possible Rootkit: CDORKED A] - "
              . CYAN "Evidence of CDORKED A Rootkit found." );
    }
}

sub check_for_cdorked_B {
    my $has_cdorked_b = 0;
    my @files = ( '/usr/sbin/arpd ', '/usr/sbin/tunelp ', '/usr/bin/s2p ' );
    my $cdorked_files;
    for my $file (@files) {
        if ( -e $file ) {
            $has_cdorked_b = 1;
            $cdorked_files .= "[$file] ";
        }
    }
    if ( $has_cdorked_b == 1 ) {
        push( @SUMMARY,
                "> [Possible Rootkit: CDORKED B] - "
              . CYAN "Evidence of CDORKED B Rootkit found.\n\t Found "
              . $cdorked_files
              . " [Note space at end of files]" );
    }
}

sub check_for_evasive_libkey {
    my $EvasiveLibKey = run_quiet( 3, 'strings', '/etc/ld.so.cache' );
    return unless defined $EvasiveLibKey && length $EvasiveLibKey;
    if ( $EvasiveLibKey =~ m{/tls} ) {
        push( @SUMMARY, "> [Possible Rootkit: Ebury/Libkeys] - " . CYAN "Hidden/Evasive evidence of Ebury/Libkeys Rootkit found.\n\t \\_ TECH-759");
    }
}

sub check_for_unowned_libkeyutils_files {
    return if !$LIBKEYUTILS_FILES_REF;
    my @unowned_libs;
    for my $lib (@$LIBKEYUTILS_FILES_REF) {
        chomp( my $rpm_check =
              run_quiet( 0, 'rpm', '-qf', "$lib" ) );
        if ( $rpm_check =~ /owned/ ) {
            push @unowned_libs, $lib;
        }
    }
    if (@unowned_libs) {
        return if ($rootkitsfound);
        push( @SUMMARY,
            "> [Possible Rootkit: Ebury/Libkeys] - "
              . CYAN "Library/file is unowned" );
        for my $unowned_lib (@unowned_libs) {
            my $id = file_report_id($unowned_lib);
            next if exists $CSI_REPORTED_FILES{$id};
            push( @SUMMARY, expand( CYAN "\t\\_ $unowned_lib is not owned by any RPM" ) );
            vtlink($unowned_lib);
            $CSI_REPORTED_FILES{$id} = 1;
        }
    }
}

sub check_for_keyutils_ssh_backdoor {
    # SOP-1005 Reported IOC (customer report, observed on AlmaLinux 9)
    my $showHeader = 0;

    my $sshd_effective = run_quiet( 4, 'sshd', '-T' );
    if ( defined $sshd_effective && length $sshd_effective ) {
        if ( $sshd_effective =~ m{authorizedkeysfile\s+/proc/self/environ}i ) {
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "sshd's effective configuration (sshd -T) points AuthorizedKeysFile at /proc/self/environ - a known SSH backdoor technique, never a legitimate setting.";
            $showHeader = 1;
        }
        if ( $sshd_effective =~ m{forcecommand\s+/bin/sh}i && $sshd_effective =~ m{authenticationmethods\s+publickey}i ) {
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "sshd's effective configuration combines ForceCommand /bin/sh with AuthenticationMethods publickey - matches a reported live SSH backdoor.";
            $showHeader = 1;
        }
    }
    my @known_backdoor_strings = (
        'AAAAB3NzaC1yc2EAAAADAQABAAABAQDnqbL/iQkXPn4iZaELLTRQ+mDtMWz/MQWgwtv3U0r8WdI+ky3TC39PaeoJrnKZtG4LS0qOg2sUziDeR9QFfBCV1/2OOb+5JwH4t0PWCUY7aY0piCG9xpuMHREpDgXqmUKQZvjKWa1fIp13HVJp4ru39WIElfh1O71cf66XeYN53fFoZijZVYYzjFhIz48yrIoriyu13hqiLjlm4UT5govli7fSGzPB93za9VC5F+OSjEN60Hg0mW+hSCS7MiqjeNth1G+ferlC7amH04Rlk/zlwX8/pAjs5Ew8CXaBQhU1fZNLgUju4wzqEZHgYH04ThBsAtNT1+U8FsR3jmEgOq9T',
        'AAAAC3NzaC1lZDI1NTE5AAAAIP1kgGfhg9U2bhTq0GEEPrkNl4ToMji8i8igbqLpXdTu',
        'MIGJAoGBAOadSGBGG9x/f1/U6KdwxfGzqSj5Bcy4aZpKv77uN4xYdS5HWmEub5Rj',
    );
    my @files_to_grep = ('/root/.ssh/authorized_keys');
    push @files_to_grep, @{ $LIBKEYUTILS_FILES_REF } if ( $LIBKEYUTILS_FILES_REF && ref($LIBKEYUTILS_FILES_REF) eq 'ARRAY' );
    for my $file (@files_to_grep) {
        chomp($file);
        next unless -f $file && -r _;
        for my $needle (@known_backdoor_strings) {
            if ( run_quiet( 0, 'grep', '-F', $needle, $file ) ) {
                push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Found a known malicious backdoor key/fragment inside " . WHITE $file;
                $showHeader = 1;
            }
        }
    }
    for my $envfile ( glob('/proc/*/environ') ) {
        next unless -r $envfile;
        for my $needle (@known_backdoor_strings) {
            if ( run_quiet( 0, 'grep', '-a', '-F', $needle, $envfile ) ) {
                my ($pid) = ( $envfile =~ m{/proc/(\d+)/environ} );
                push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Found a known malicious backdoor key/fragment in the environment of process " . ( $pid // '?' );
                $showHeader = 1;
            }
        }
    }
    for my $mapsfile ( glob('/proc/*/maps') ) {
        next unless -r $mapsfile;
        my $hit = run_quiet( 0, 'grep', 'libkeyutils', $mapsfile );
        next unless $hit;
        my ($pid) = ( $mapsfile =~ m{/proc/(\d+)/maps} );
        my $comm = run_quiet( 0, 'cat', "/proc/$pid/comm" );
        chomp($comm) if defined $comm;
        $pid  //= '?';
        $comm //= '?';
        if ( $hit =~ m{libkeyutils\.so\.1\.10\.2} ) {
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Process $pid ($comm) has the trojaned libkeyutils.so.1.10.2 mapped into memory" . ( $hit =~ m{\(deleted\)} ? " [ deleted ]" : '' ) . " - marker for the hidden preload backdoor found inside a live process.";
            $showHeader = 1;
        }
        elsif ( $hit =~ m{libkeyutils\.so\S*\s*\(deleted\)} ) {
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Process $pid ($comm) has a deleted libkeyutils.so mapped into memory.";
            $showHeader = 1;
        }
    }
    if ( $LIBKEYUTILS_FILES_REF && ref($LIBKEYUTILS_FILES_REF) eq 'ARRAY' ) {
        for my $file ( @{ $LIBKEYUTILS_FILES_REF } ) {
            chomp($file);
            next unless -f $file && -r _;
            my $hits = 0;
            for my $pattern ( 'AuthorizedKeysFile /proc/self/environ', 'ForceCommand /bin/sh', 'PubkeyAcceptedKeyTypes +ssh-ed25519,ssh-rsa', 'Version 1.8.3' ) {
                $hits++ if run_quiet( 0, 'grep', '-F', $pattern, $file );
            }
            $hits++ if run_quiet( 0, 'grep', '-E', 'event-[0-9A-Za-z]{16}', $file );
            if ( $hits >= 2 ) {
                push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "$file contains multiple string signatures associated with a reported keyutils/SSH backdoor.";
                $showHeader = 1;
            }
        }
    }
    if ( $LIBKEYUTILS_FILES_REF && ref($LIBKEYUTILS_FILES_REF) eq 'ARRAY' && has_command('nm') ) {
        for my $file ( @{ $LIBKEYUTILS_FILES_REF } ) {
            chomp($file);
            next unless -f $file && -r _;
            my $symbols = run_quiet( 0, 'nm', '-D', '--defined-only', $file );
            next unless $symbols;
            my @susp_symbols = grep { $symbols =~ /\b\Q$_\E\b/ } qw( connect execve system readdir readdir64 readlink readlinkat );
            if (@susp_symbols) {
                push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "$file exports unexpected symbol(s) [ " . join( ', ', @susp_symbols ) . " ] - the real keyutils library never does this.";
                $showHeader = 1;
            }
        }
    }

    if ($showHeader) {
        push @SUMMARY, expand( CYAN "\t\\_ Consistent with a reported OS-level (OpenSSH/PAM/keyutils) SSH backdoor using a trojaned libkeyutils.so and the AuthorizedKeysFile /proc/self/environ technique - investigate immediately if flagged, this is not a false-positive-prone check." );
    }
}

sub check_for_libkeyutils_preload {
    my $showHeader = 0;

    my @preload_targets = ( '/etc/ld.so.preload' );
    for my $target (@preload_targets) {
        next unless -f $target && -r $target;
        open( my $fh, '<', $target ) or next;
        my $content = do { local $/; <$fh> };
        close($fh);
        next unless defined $content && length $content;
        if ( $content =~ m{(libkeyutils\.so\.1\.10\.2)} ) {
            my $badref = $1;
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "$target references $badref - persistent preload backdoor.";
            chomp($content);
            push @SUMMARY, expand( RED "\t\\_ $content" ) if ( $content =~ m{libkeyutils} );
            $showHeader = 1;
        }
    }

    my @persist_paths = qw(
      /etc/environment /etc/profile /etc/profile.d /etc/bashrc
      /etc/csh.cshrc /etc/csh.login /etc/security/pam_env.conf
      /etc/pam.d /etc/sysconfig /etc/systemd/system /usr/lib/systemd/system
      /etc/init.d /etc/rc.local /etc/rc.d/rc.local /etc/crontab /etc/cron.d
      /etc/cron.daily /etc/cron.hourly /var/spool/cron /root/.bashrc
      /root/.bash_profile /root/.profile /etc/ssh/sshd_config /etc/ld.so.conf.d
    );
    for my $target (@persist_paths) {
        next unless -e $target;
        my $grep_hits = run_quiet( 0, 'grep', '-rnaE', 'LD_PRELOAD=[^ ]*libkeyutils\\.so\\.1\\.10\\.2', $target );
        next unless defined $grep_hits && length $grep_hits;
        push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Found LD_PRELOAD preload backdoor reference in $target:";
        for my $line ( split /\n/, $grep_hits ) {
            push @SUMMARY, expand( RED "\t\\_ $line" );
        }
        $showHeader = 1;
    }

    my @preload_env_hits;
    for my $envfile ( glob('/proc/*/environ') ) {
        next unless -r $envfile;
        my $env = run_quiet( 0, 'grep', '-a', 'libkeyutils\\.so\\.1\\.10\\.2', $envfile );
        next unless defined $env && length $env;
        my ($pid) = ( $envfile =~ m{/proc/(\d+)/environ} );
        push @preload_env_hits, $pid // '?';
    }
    if (@preload_env_hits) {
        push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Process(es) " . join( ', ', @preload_env_hits ) . " have libkeyutils.so.1.10.2 in their environment (LD_PRELOAD).";
        $showHeader = 1;
    }

    if ($showHeader) {
        push @SUMMARY, expand( CYAN "\t\\_ Consistent with the trojaned libkeyutils hidden-preload backdoor. Investigate immediately." );
    }
}

sub check_for_libkeyutils_soname_symlink {
    my $showHeader = 0;
    my $bad_name   = 'libkeyutils.so.1.10.2';

    my @sonames = qw( /usr/lib64/libkeyutils.so.1 /usr/lib64/libkeyutils.so /usr/lib/libkeyutils.so.1 /usr/lib/libkeyutils.so );
    for my $link (@sonames) {
        next unless -l $link;
        my $target = readlink($link);
        next unless defined $target;
        push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "$link -> $target is pointing at the known-trojaned library $bad_name" if ( $target =~ m{\Q$bad_name\E} );
        my $owner = run_quiet( 0, 'rpm', '-qf', "$link" );
        if ( defined $owner && length $owner && $owner =~ m{not owned} ) {
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "$link -> $target is not owned by any package (rpm -qf: $owner).";
        }
        $showHeader = 1 if ( $target =~ m{\Q$bad_name\E} || ( defined $owner && $owner =~ m{not owned} ) );
    }

    if ($showHeader) {
        push @SUMMARY, expand( CYAN "\t\\_ The ld.so soname symlink is a persistence/redirect vector used by this backdoor family." );
    }
}

sub check_for_generic_sharedlib_backdoor {
    my $showHeader = 0;
    my @markers = (
        'AuthorizedKeysFile /proc/self/environ',
        'BEGIN RSA PUBLIC KEY',
        'ForceCommand /bin/sh',
        'PubkeyAcceptedKeyTypes +ssh-ed25519,ssh-rsa',
    );
    my %seen_path;

    for my $mapsfile ( glob('/proc/*/maps') ) {
        next unless -r $mapsfile;
        my ($pid) = ( $mapsfile =~ m{/proc/(\d+)/maps} );
        my $comm = run_quiet( 0, 'cat', "/proc/$pid/comm" );
        chomp($comm) if defined $comm;
        open( my $fh, '<', $mapsfile ) or next;
        while ( my $line = <$fh> ) {
            my @fields = split /\s+/, $line, 6;
            next unless @fields >= 6;
            my ( $perms, $path ) = ( $fields[1], $fields[5] );
            next unless defined $perms && defined $path;
            next unless $perms eq 'r-xp';
            next if $path =~ /\A\[/;
            next if $seen_path{$path}++;
            next unless -f $path && -r $path;
            my $hits = 0;
            for my $marker (@markers) {
                $hits++ if run_quiet( 0, 'grep', '-aF', $marker, $path );
            }
            next unless $hits >= 2;
            push @SUMMARY, "> [Possible SSH Backdoor: trojaned libkeyutils] - " . CYAN "Mapped shared library $path (seen in PID $pid ($comm)) contains " . $hits . "/" . scalar(@markers) . " backdoor markers - name-independent IOC, may be the trojan family under a different filename.";
            $showHeader = 1;
        }
        close($fh);
    }

    if ($showHeader) {
        push @SUMMARY, expand( CYAN "\t\\_ This check is name-independent: it flags ANY mapped library embedding the reported SSH backdoor config strings. Review flagged paths before assuming false positive." );
    }
    return;
}

sub check_for_ebury_2024_IOCs {
    # Ebury's userland rootkit hides its own files, process, and socket
    # from a compromised shell by hooking libc functions and injecting
    # itself via LD_PRELOAD into subprocesses spawned under an
    # Ebury-infected SSH session. Per ESET's "Ebury is alive but
    # unseen" whitepaper (May 2024), setting these three environment
    # variables prevents the rootkit from activating in child
    # processes, so every external command this check runs is spawned
    # with them cleared. This doesn't help if csi.pl itself is already
    # running under an Ebury-compromised shell, but it stops our own
    # subprocess calls from being silently hooked.
    local $ENV{'H'}          = 1;
    local $ENV{'LD_PRELOAD'} = '';
    local $ENV{'LD_DEBUG'}   = '';

    my $showHeader = 0;
    my $header_text = "> Possible Ebury compromise detected [ See: https://www.welivesecurity.com/en/eset-research/ebury-alive-unseen-400k-linux-servers-compromised-cryptocurrency-theft-financial-gain/ ]";

    # Known filenames used to hide the Ebury payload next to a lightly
    # patched libkeyutils.so (either a DT_NEEDED hijack or dlopen()'d
    # from the patched library's constructor).
    my @side_libs = qw(
        libkeystats.so libkeyctl.so librwctl.so
        libns2.so libns5.so libpw3.so libpw5.so
        libsbr.so libslr.so libstz.so libtsq.so libtsr.so
    );

    # Known SHA-1 hashes of Ebury and related malware samples, from the
    # Files IoC table in the ESET whitepaper.
    my %known_sha1 = (
        '98fbd545b5c1b1fe185730ba9b1cd4bebfae4476' => 'Ebury v1.7.0p (libstz.so)',
        '44b04cfc095f93d17b1bd4f8820c16843fcbac3e' => 'Ebury v1.7.3 (libkeyutils.so)',
        '013647e5ad347539eef6c5933b16ad01b1806c3c' => 'Ebury v1.8.0 (libkeyutils.so)',
        '787a93f86e7f5fcf922e996b577df532270c7184' => 'Ebury v1.8.1 (libllz564)',
        'e7debd6e453192ad8376db5bab03ed0d87566591' => 'Ebury v1.8.2 (libllz564)',
        'cd9a5b823906cc620b28d69dbdb11bd9fe6b3e03' => 'Ebury v1.6.3 (libkeyutils.so)',
        'ddae9417470f832db550efb716b5baeaaaa35372' => 'Ebury v1.6.2fp (libsbr.so)',
        '71ca9b7c418264c2c856d47483666d123861d476' => 'Ebury v1.7.0c (libkeystats.so)',
        '4a7303dd8e7bbbf063463b3852245abdd343f5b6' => 'Ebury v1.7.3c (libkeystats.so)',
        'dfaecf7ebfc169cdf923af421edd537cce536a64' => 'Ebury v1.7.4c (librwctl.so)',
        '3137dca3f6fbd566f4ed2f49076a63d84869e13c' => 'Ebury v1.7.4d (libkeyutils.so)',
        '96fd9b3064f04ee3063b2b103f856bb729b58749' => 'FrizzySteal (ibz.so)',
        '53829463a7de8c4bace97b1f6925728f3421df53' => 'Modified 3proxy used by HelimodProxy (pmtad)',
        '947eee633e9347f72625fb652f94488a4b2b37f0' => 'Modified 3proxy used by HelimodProxy (pmtad)',
        'e39667aa137e315bc26eaef791ccab52938fd809' => 'HelimodProxy Apache module (mod_dir.so)',
        '0b91c3c2627f9948b8f3446822f99faf88081267' => 'HelimodRedirect Apache module (mod_dir.so)',
        '580e6075c65d867667d507e2b00c8eef79c907a1' => 'HelimodRedirect Apache module (mod_auth_basic.so)',
        '3988d1a743e83d532130bc8090a7bc7001fe1bb0' => 'HelimodRedirect Apache module (mod_authn_file.so)',
        '429a81bbd18a35c3c4d1dcb8bc76f5a7d9724a79' => 'HelimodRedirect Apache module (mod_authz_host.so)',
        '16ee09926a2109262686d58974079adc25e31aa1' => 'HelimodRedirect Apache module (mod_authz_user.so)',
        'ec4941bdd9ffb241968fd59a28b70bce288ed261' => 'HelimodRedirect Apache module (mod_dir.so)',
        'a64d6c7444fc2404a589ed7f8527e698682a3e68' => 'HelimodRedirect Apache module (mod_env.so)',
        '15560b44286122fa0679c6c2368817ce2dc747e6' => 'HelimodSteal Apache module (mod_auth_basic.so)',
        '94532111459e024bcb7e2025a6c145876a46f829' => 'HelimodSteal Apache module (mod_authn_file.so)',
        'ad350d7da4bf1f7080026b683f93401cd735e974' => 'HelimodSteal Apache module (mod_authz_host.so)',
        '75e8a197b6a9a7903ca43782bdd77cd9611fefe0' => 'HelimodSteal Apache module (mod_authz_user.so)',
    );

    # Abstract UNIX socket names used by the persistent "Ebury process"
    # that holds state, configuration, and stolen credentials.
    my @abstract_sockets = (
        '/dev/event-E4LgEFWIcy', '/dev/event/loop0', '/dev/stats-MxPAxNpy3x',
        '/proc/udevd', '/proc/ulog',
        '/run/systemd/journal-YAjXO8luqOa', '/run/systemd/journal/dlog',
        '/run/systemd/log', '/run/systemd/log-90zMvYX7uL', '/run/systemd/log-wuO3nuFBHN',
        '/tmp/dbus-0m9eDQpdXZ', '/tmp/dbus-9XZXkmdfpN', '/tmp/dbus-VdyGBaqZws',
        '/tmp/dbus-Xrga2cOewg', '/tmp/dbus-ZP7tFO4xsL', '/tmp/dbus-kZ8VEtJDOJ',
        '/tmp/dbus-luzG4UqDt8', '/tmp/dbus-n3UUkeqEZG', '/tmp/dbus-vBWUDhHCHp',
        'event-CRbBwZlvXa', 'ACPI-NYlT78Tj', 'UDEV-4kAmkRW3',
    );

    # IP addresses known to be used by Ebury operators to connect back
    # to compromised servers, to receive exfiltrated credentials/HTTP
    # POST data, or embedded in the trojanized iptables-multi
    # "hide_me" allow-list.
    my @network_iocs = qw(
        45.59.120.146 65.21.54.164 141.255.166.187 146.70.124.102
        185.59.103.8 195.123.225.83 213.232.235.104
        185.145.245.167 135.181.148.230 141.164.52.243
        217.163.23.173 140.82.34.55 194.36.191.108 94.140.120.163
    );

    # Domains used for DGA-based and HTTP-based exfiltration.
    my @network_domains = qw( pbarsec.com checklicence.net qimpj6kkofzf.biz op3f1libgh.biz larfj7g1vaz3y.net );

    #################################################################
    # 1. libkeyutils.so and known Ebury "side library" filenames:   #
    #    check for the setuid bit, a known-bad hash, or a NEEDED    #
    #    dependency that isn't libc.                                #
    #################################################################
    my @lib_dirs = qw( /lib /lib64 /usr/lib /usr/lib64 /lib/tls /lib64/tls /usr/lib/tls /usr/lib64/tls );
    my $has_readelf = has_command('readelf');
    for my $dir (@lib_dirs) {
        next unless -d $dir;
        opendir( my $dh, $dir ) or next;
        my @files = readdir($dh);
        closedir($dh);
        for my $file (@files) {
            next unless $file =~ /^libkeyutils\.so(\.|$)/ || grep { $_ eq $file } @side_libs;
            my $fullpath = "$dir/$file";
            next unless -f $fullpath || -l $fullpath;

            if ( -f $fullpath && ( ( stat($fullpath) )[2] & 04000 ) ) {
                push @SUMMARY, $header_text unless ($showHeader);
                $showHeader = 1;
                push @SUMMARY, expand( CYAN "\t\\_ $fullpath has the SETUID bit set - " . YELLOW "shared libraries never need this; Ebury sets it to recognize its own malicious file internally" );
            }

            my $sha1 = run_quiet( 4, 'sha1sum', $fullpath );
            my ($hash) = ( split( /\s+/, $sha1 ) )[0];
            if ( $hash && $known_sha1{ lc($hash) } ) {
                push @SUMMARY, $header_text unless ($showHeader);
                $showHeader = 1;
                push @SUMMARY, expand( CYAN "\t\\_ $fullpath matches a known hash of " . YELLOW $known_sha1{ lc($hash) } );
            }

            next unless $has_readelf;
            my $needed = run_quiet( 0, 'readelf', '-d', $fullpath );
            for my $line ( split /\n/, $needed ) {
                next unless $line =~ /\(NEEDED\).*\[([^\]]+)\]/;
                my $dep = $1;
                next if $dep =~ /^(?:libc\.so|libpthread\.so|libdl\.so|ld-linux|libresolv\.so)/;
                push @SUMMARY, $header_text unless ($showHeader);
                $showHeader = 1;
                push @SUMMARY, expand( CYAN "\t\\_ $fullpath has an unusual dependency on " . RED $dep . YELLOW " - possible Ebury DT_NEEDED hijack" );
            }
        }
    }

    #################################################################
    # 2. libz.so*: FrizzySteal patches libz to add a DT_NEEDED entry #
    #    pointing to itself.                                        #
    #################################################################
    if ($has_readelf) {
        for my $dir (@lib_dirs) {
            next unless -d $dir;
            opendir( my $dh, $dir ) or next;
            my @files = grep { /^libz\.so(\.|$)/ } readdir($dh);
            closedir($dh);
            for my $file (@files) {
                my $fullpath = "$dir/$file";
                next unless -f $fullpath;
                my $needed = run_quiet( 0, 'readelf', '-d', $fullpath );
                for my $line ( split /\n/, $needed ) {
                    next unless $line =~ /\(NEEDED\).*\[([^\]]+)\]/;
                    my $dep = $1;
                    next if $dep =~ /^(?:libc\.so|ld-linux)/;
                    push @SUMMARY, $header_text unless ($showHeader);
                    $showHeader = 1;
                    push @SUMMARY, expand( CYAN "\t\\_ $fullpath has an unusual dependency on " . RED $dep . YELLOW " - possible FrizzySteal DT_NEEDED hijack" );
                }
            }
        }
    }

    #################################################################
    # 3. Abstract UNIX socket used by the persistent "Ebury process"#
    #################################################################
    if ( open( my $fh, '<', '/proc/net/unix' ) ) {
        while (<$fh>) {
            for my $sock (@abstract_sockets) {
                next unless index( $_, $sock ) != -1;
                push @SUMMARY, $header_text unless ($showHeader);
                $showHeader = 1;
                push @SUMMARY, expand( CYAN "\t\\_ Found an abstract UNIX socket known to be used by Ebury: " . RED $sock );
                last;
            }
        }
        close($fh);
    }

    #################################################################
    # 4. Trojanized iptables-multi used to hide firewall rules      #
    #    ("hide_me") and allow specific IPs through.                #
    #################################################################
    for my $path ( '/sbin/iptables-multi-1.4.7', '/usr/sbin/iptables-multi' ) {
        next unless -e $path;
        push @SUMMARY, $header_text unless ($showHeader);
        $showHeader = 1;
        push @SUMMARY, expand( CYAN "\t\\_ Found $path - " . YELLOW "this exact path is called out by ESET as a known location for a trojanized iptables-multi binary used to hide Ebury-related firewall rules. Verify manually (e.g. compare against the real package) before assuming compromise." );
    }

    #################################################################
    # 5. Apache/nginx modules matching known Helimod family hashes  #
    #################################################################
    for my $dir ( '/etc/apache2/modules', '/usr/local/apache/modules' ) {
        next unless -d $dir;
        opendir( my $dh, $dir ) or next;
        my @files = grep { /\.so$/ } readdir($dh);
        closedir($dh);
        for my $file (@files) {
            my $fullpath = "$dir/$file";
            next unless -f $fullpath;
            my $sha1 = run_quiet( 4, 'sha1sum', $fullpath );
            my ($hash) = ( split( /\s+/, $sha1 ) )[0];
            next unless $hash && $known_sha1{ lc($hash) };
            push @SUMMARY, $header_text unless ($showHeader);
            $showHeader = 1;
            push @SUMMARY, expand( CYAN "\t\\_ $fullpath matches a known hash of " . YELLOW $known_sha1{ lc($hash) } );
        }
    }

    #################################################################
    # 6. Active/listening connections to known Ebury-related IPs    #
    #################################################################
    if ( has_command('ss') ) {
        my $conns = run_quiet( 0, 'ss', '-tn' );
        for my $line ( split /\n/, $conns ) {
            for my $ip (@network_iocs) {
                next unless index( $line, $ip ) != -1;
                push @SUMMARY, $header_text unless ($showHeader);
                $showHeader = 1;
                push @SUMMARY, expand( CYAN "\t\\_ Found a network connection to a known Ebury-related IP address: " . RED $ip );
                push @SUMMARY, expand( "\t\t\\_ $line" );
                last;
            }
        }
    }

    #################################################################
    # 7. /etc/hosts entries for known Ebury-related domains         #
    #################################################################
    if ( open( my $fh, '<', '/etc/hosts' ) ) {
        while (<$fh>) {
            for my $dom (@network_domains) {
                next unless /\Q$dom\E/i;
                push @SUMMARY, $header_text unless ($showHeader);
                $showHeader = 1;
                push @SUMMARY, expand( CYAN "\t\\_ /etc/hosts references a known Ebury-related domain: " . RED $dom );
                last;
            }
        }
        close($fh);
    }

    return;
}

sub check_for_ebury_ssh_G {
    my $ssh = '/usr/bin/ssh';
    return if !-e $ssh;
    return if !-f _;
    return if !-x _;
    return if -z _;
    my $ssh_version = timed_run( 0, $ssh, '-V' );
    return if $ssh_version !~ m{ \A OpenSSH_5 }xms;
    my $ssh_G = timed_run( 0, $ssh, '-G' );

    if ( $ssh_G !~ /illegal|unknown/ ) {
        push( @SUMMARY,
                "> [Possible Rootkit: ssh Binary] - "
              . CYAN "Evidence of hacked ssh binary found.\n\t "
              . $ssh
              . " -G did not return either 'illegal' or 'unknown'" );
    }
}

sub check_for_ebury_ssh_shmem {
    return if !defined( $IPCS_REF->{root}{mp} );
    for my $href ( @{ $IPCS_REF->{root}{mp} } ) {
        my $shmid = $href->{shmid};
        my $cpid  = $href->{cpid};
        if (   $PROCESS_REF->{$cpid}{CMD}
            && $PROCESS_REF->{$cpid}{CMD} =~ m{ \A /usr/sbin/sshd \b }x )
        {
            push( @SUMMARY,
                "> [Possible Rootkit: SSHd Shared Memory] - "
                  . CYAN
                  "Evidence of hacked SSHd Shared Memory found.\n\t cpid: "
                  . $cpid
                  . " - shmid: "
                  . $shmid
                  . "." );
        }
    }
}

sub check_for_glutton_php {
    return unless has_command('netstat');
    return unless my $netstat_out = run_quiet( 0, 'netstat', '-upnl' );
    for my $line ( split( '\n', $netstat_out ) ) {
        if ( $line =~ m{php-fpm} ) {
            push( @SUMMARY, "> [Possible Glutton PHP Backdoor] - " . CYAN "php-fpm running on udp port: " . $line );
            last;
        }
    }
    return unless my $netstat_out = run_quiet( 0, 'netstat', '-pnu' );
    for my $line ( split( '\n', $netstat_out ) ) {
        if ( $line =~ m{kworker} ) {
            push( @SUMMARY, "> [Possible Glutton PHP Backdoor] - " . CYAN "kworker process ESTABLISHED on udp port: " . $line );
            last;
        }
    }
}


sub check_for_melofee {
    return unless has_command('netstat');
    return unless my $netstat_out = run_quiet( 0, 'netstat', '-tpn' );
    for my $line ( split( '\n', $netstat_out ) ) {
        if ( $line =~ m{kworkerx} ) {
            push( @SUMMARY, "> [Possible Rootkit: Melofee] - " . CYAN "kworkerx kernel driver found: " . $line );
            last;
        }
    }
}

sub check_for_ebury_socket {
    return unless has_command('netstat');
    return unless my $netstat_out = run_quiet( 0, 'netstat', '-nap' );
    for my $line ( split( '\n', $netstat_out ) ) {
        if ( $line =~ m{@/proc/udevd|@/run/systemd/log} ) {
            push( @SUMMARY, "> [Possible Rootkit: Ebury] - " . CYAN "Ebury socket connection found: " . $line );
            last;
        }
    }
}

sub check_for_ngioweb {
    return if ( !-e "/etc/machine-id" );
    return unless (run_quiet( 3, 'grep', 'ddb0b49d10ec42c38b1093b8ce9ad12a', '/etc/machine-id' ) );
    push( @SUMMARY, "Found evidence of Linux.Ngioweb Rootkit\n\t\\_ /etc/machine-id contains: ddb0b49d10ec42c38b1093b8ce9ad12a");
}

sub check_for_hiddenwasp {
    if ( -e ("/lib/libselinux.a") ) {
        my $HideShell = run_quiet( 3, 'strings', '/lib/libselinux.a' );
        if ( grep { /HIDE_THIS_SHELL/ } $HideShell ) {
            push @SUMMARY, "> Found HIDE_THIS_SHELL in the /lib/libselinux.a file. Could indicate HiddenWasp Rootkit";
        }
    }
}

sub check_for_fritzfrog {
    return unless has_command('lsof');
    my $lsof = run_quiet( 0, 'lsof' );
    return unless defined $lsof && length $lsof;
    my @lsof = split /\n/, $lsof;
    foreach $lsof(@lsof) {
        chomp($lsof);
        next unless( $lsof =~ m/^(nginx|ifconfig|php-fpm|apache2|libexec)'/ );
        next unless( $lsof =~ m/deleted/ );
        my ( $binary, $pid, $user ) = (split( /\s+/, $lsof));
        next unless( $user eq 'root' );
        push @SUMMARY, "> Found possible FritzFrog malware. $binary running on pid $pid";
    }
}

sub check_for_log4JShell_attempts {
    my @logs2chk;
    my $regexp = '\$?\{jndi:(ldap|ldaps|rmi|dns):\/[\/]?[a-z-\.0-9].*|\${jndi:\${lower:l}\${lower:d}\${lower:a}\${lower:p}:\/[\/]?[a-z-\.0-9].*|\${jndi:\${lower:l}\${lower:d}a\${lower:p}:\/[\/]?[a-z-\.0-9].*';
    @logs2chk = glob( q{ /var/log/nginx/domains/*_log });
    push @logs2chk, '/var/log/apache2/access_log';
    push @logs2chk, '/var/log/apache2/error_log';
    push @logs2chk, '/usr/local/cpanel/logs/access_log';
    push @logs2chk, '/usr/local/cpanel/logs/login_log';
    push @logs2chk, '/usr/local/cpanel/logs/session_log';
    my $showHeader=0;
    my $lastlogfile = "";
    foreach my $logfile(@logs2chk) {
        open( my $fh, '<', $logfile ) or next;
        while( <$fh> ) {
            chomp;
            if ( $_ =~ m/$regexp/gmi ) {
                push @INFO, "> Found attempts of old Log4JShell hacks in the following log file(s). Should be checked but might be false-positives." unless( $showHeader );
                $showHeader=1;
                push @INFO, CYAN "\t\\_ $logfile contains " . MAGENTA "\${jndi:ldap " . GREEN "( Check with " . WHITE "grep '\${jndi:ldap' $logfile" . GREEN " )" unless( $logfile eq $lastlogfile );
                $lastlogfile = $logfile;
            }
        }
        close ( $fh );
    }
}

sub check_for_dirtycow_passwd {
    return unless my $gecos = ( getpwuid(0) )[6];
    if ( $gecos eq "pwned" ) {
        push( @SUMMARY,
            "> [DirtyCow] - Evidence of FireFart/DirtyCow compromise found." );
        push( @SUMMARY,
            expand( CYAN
"\t \\_ Run: getent passwd 0 and notice the 5th field says 'pwned'"
        ) );
        my $HasPwnd =
          run_quiet( 4, 'getent', 'passwd', '0' );
        chomp($HasPwnd);
        push( @SUMMARY, expand( MAGENTA "\t \\_ $HasPwnd" ) );
    }
    opendir my $dh, "/tmp";
    my @tmpdirfiles = readdir($dh);
    closedir $dh;
    foreach my $tmpfile(@tmpdirfiles) {
        next unless( $tmpfile =~ m/passwd/ );
        my $passwdBAK = run_quiet( 4, 'stat', '-c', "%n [Owned by %U]", "/tmp/$tmpfile" );
        my @passwdBAK = split /\n/, $passwdBAK;
        my $passwdBAKcnt = @passwdBAK;
        my $passwdBAK;
        if ( $passwdBAKcnt > 0 ) {
            push( @SUMMARY, MAGENTA "> Possible backup of /etc/passwd found (could indicate root comp):" );
            foreach $passwdBAK (@passwdBAK) {
                chomp($passwdBAK);
                push( @SUMMARY, expand( CYAN "\t\\_ " . $passwdBAK ) );
            }
        }
    }
}

sub check_for_dragnet {
    my $found = 0;
    if ( open my $fh, '<', '/proc/self/maps' ) {
        while (<$fh>) {
            if (m{ (\s|\/) libc\.so\.0 (\s|$) }x) {
                push( @SUMMARY,
                    "> [Possible Rootkit: Dragnet] - "
                      . CYAN
"Evidence of Dragnet Rootkit found.\n\t libc.so.0 was found in process maps."
                );



   $found = 1;
                last;
            }
        }
        close($fh);
    }
}

sub check_for_suckit {
    my $SuckItCount = 0;
    my @dirs =
      qw( /sbin /etc/rc.d/rc0.d /etc/rc.d/rc1.d /etc/rc.d/rc2.d /etc/rc.d/rc3.d /etc/rc.d/rc4.d /etc/rc.d/rc5.d /etc/rc.d/rc6.d /etc/.MG /usr/share/locale/sk/.sk12 /dev/sdhu0/tehdrakg /usr/lib/perl5/site_perl/i386-linux/auto/TimeDate/.packlist /dev/.golf /lib );
    my @files = qw( sk S23kmdac .x );
    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            my $fullpath = $dir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                $SuckItCount++;
            }
        }
    }
    if ( -e "/sbin/init" ) {
        my $SuckItStrings = run_quiet( 3, 'strings', '-a', '/sbin/init' );
        if ( defined $SuckItStrings && $SuckItStrings =~ m{HOME=[a-zA-Z0-9]|fuck|backdoor|bin/rcpc|bin/login}i ) {
            $SuckItCount++;
        }
    }
    my $procMaps = run_quiet( 4, 'cat', '/proc/1/maps' );
    if ( defined $procMaps && $procMaps =~ m{init\.}i ) {
        $SuckItCount++;
    }
    my $initSymLink    = run_quiet( 2, 'ls', '-li', '/sbin/init' );
    my $telinitSymLink = run_quiet( 2, 'ls', '-li', '/sbin/telinit' );
    if ( defined $initSymLink && defined $telinitSymLink ) {
        my ( $SLInode1, $isLink1 ) = ( split( /\s+/, $initSymLink ) )[ 0, 1 ];
        my ( $SLInode2, $isLink2 ) = ( split( /\s+/, $telinitSymLink ) )[ 0, 1 ];
        if ( defined $SLInode1 && defined $SLInode2 && defined $isLink1 && defined $isLink2 ) {
            if ( $SLInode1 == $SLInode2 and substr( $isLink1, 0, 1 ) ne "l" or substr( $isLink2, 0, 1 ) ne "l" ) {
                $SuckItCount++;
            }
        }
    }
    my $touch_result = run_quiet( 2, 'touch', "$csidir/suckittest.mem", "$csidir/suckittest.xrk" );
    if ( !defined $touch_result && ( !-e "$csidir/suckittest.mem" or !-e "$csidir/suckittest.xrk" ) ) {
        $SuckItCount++;
    }
    if ( $SuckItCount > 1 ) {
        push( @SUMMARY,
            "> [Possible Rootkit: SuckIt] - "
              . CYAN
"$SuckItCount out of 6 checks used have detected evidence of the SuckIt Rootkit."
        );
        if ( $SuckItCount > 2 ) {
            push( @SUMMARY,
                "  (More than 3 checks being positive, should be investigated)"
            );
        }
    }
    if ( -e "$csidir/suckittest.mem" ) { unlink("$csidir/suckittest.mem"); }
    if ( -e "$csidir/suckittest.xrk" ) { unlink("$csidir/suckittest.xrk"); }
}

sub check_authorized_keys_file {
    @susp_authkeys = get_susp_authkeys();
    my $keysfile = '/root/.ssh/authorized_keys';
    open( my $fh, '<', $keysfile ) or return;
    while( <$fh> ) {
        chomp( $_ );
        my $found = look_for_key($_);
        if ( $found ) {
            push @SUMMARY, "> Found a suspicious autheky within $keysfile";
            push @SUMMARY, expand("\t\\_ " . CYAN "$_");
        }
    }
    close($fh);
}

sub get_susp_authkeys {
    my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/suspicious_authkeys.txt');
    my $ua = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res       = $ua->get($url);
    my $susp_authkeys = $res->decoded_content;
    my @susp_authkeys = split /\n/, $susp_authkeys;
    @susp_authkeys = grep { /\S/ } @susp_authkeys;
    return @susp_authkeys;
}

sub look_for_key {
    my $key=shift;
    return 0 unless( $key );
    my $found = grep { /\Q$key\E/ } @susp_authkeys;
    return 1 if ( $found );
    return 0;
}

sub check_for_refluxfs {
    my $hasXFSmount = run_quiet( 0, 'mount' );
    my @hasXFSmount = split /\n/, $hasXFSmount;
    foreach my $mount(@hasXFSmount) {
        chomp($mount);
        next if( $mount =~ m/virtfs/ );
        next unless( $mount =~ m/xfs/ );
        last
    }
    return unless( -x '/usr/sbin/xfs_info' );
    # If we get here, at least one xfs mount was found, and xfs_info is executable.
    my $run_xfs_info = run_quiet( 0, 'xfs_info', '/' );
    my @xfs_info = split /\n/, $run_xfs_info;
    my $has_reflink = grep { /reflink=1/ } @xfs_info;
    push @SUMMARY, "> XFS Mount (on / ) has reflink=1 configured, might be susceptible to RefluXFS [CVE-2026-64600] Privelege Escalation" if ( $has_reflink );
    push @SUMMARY, expand( CYAN "\\_ Check kernel version for CVE-2026-64600 to see if protected or not" ) if ( $has_reflink );
}

sub check_for_linux_lady {
    return unless has_command('lsof');
    my $lsof = run_quiet( 2, 'lsof', '-i', 'tcp:6379' );
    return unless defined $lsof && length $lsof;
    my @lsof = split /\n/, $lsof;
    foreach $lsof(@lsof) {
        chomp($lsof);
        next unless $lsof =~ /\S/;
        my ( $comm, $pid, $user ) = (split( /\s+/, $lsof));
        next unless( $user eq 'root' );
        push @SUMMARY, "> Found socket listening on port 6379 (Redis server?). Running as root - " . RED "VERY DANGEROUS!" . expand( CYAN "\n\t\\_[ Could indicate LinuxLady rootkit ]" );
        last;
    }
}

sub check_for_twink {
    return unless has_command('lsof');
    my $lsof = run_quiet( 2, 'lsof', '-i', 'tcp:322' );
    return unless( $lsof );
    my $roots_crontab = run_quiet( 3, 'crontab', '-l', '-u', 'root' );
    my @roots_crontab = split /\n/, $roots_crontab;
    foreach my $line(@roots_crontab) {
        if ( $line =~ m{/tmp/twink} ) {
            push @SUMMARY, "> Found sshd listening on " . CYAN "port 322" . YELLOW " and " . RED "/tmp/twink" . YELLOW " in roots crontab. Indicates a possible rootkit";
            last;
        }
    }
}

sub check_for_libkeyutils_symbols {
    local $ENV{'LD_DEBUG'} = 'symbols';
    my $output = timed_run( 0, '/bin/true' );
    return unless $output;
    if ( $output =~ m{ /lib(keyutils|ns[25]|pw[35]|s[bl]r)\. }xms ) {
        push( @SUMMARY,
            "> [Possible Rootkit: Ebury] - "
              . CYAN
"Evidence of the Ebury Rootkit found in symbol table.\n\t\_ Run: LD_DEBUG=symbols /bin/true 2>&1 | egrep '/lib(keyutils|ns[25]|pw[35]|s[bl]r)\.' to confirm."
        );
    }
}

sub get_httpd_path {
    if ( -x '/usr/sbin/httpd' ) {
        return '/usr/sbin/httpd';
    }
    return;
}

sub check_for_touchfile {
    return if !-d $docdir;
    opendir( my $fh, $docdir ) or return;
    my @touchfiles =
      grep { /^\.cp\.([^\d]+)\.(\d{4}-\d{2}-\d{2})_([^_]+)_(\d+)$/ }
      readdir $fh;
    closedir $fh;
    return if ( scalar @touchfiles == 0 );
    for my $touchfile (@touchfiles) {
        if ( $touchfile =~
            /^\.cp\.([^\d]+)\.(\d{4}-\d{2}-\d{2})_([^_]+)_(\d+)$/ )
        {
            my ( $cptech, $date, $ipaddr, $ticket ) = ( $1, $2, $3, $4 );
            $date =~ s#-#/#g;
            $cptech = ucfirst $cptech;
            push( @SUMMARY,
"> $cptech reported this server at $ipaddr as compromised on $date local server time in ticket $ticket"
            );
        }
    }
}

sub logit {
    my $Message2Log = shift;
    my $date        = `date`;
    chomp($Message2Log);
    chomp($date);
    if ( ! -d "$csidir" ) {
        mkdir( "$csidir", 0755 );
    }
    my $log_fh;
    unless ( open( $log_fh, '>>', "$csidir/csi.log" ) ) {
        warn "Could not open $csidir/csi.log for logging: $!\n";
        return;
    }
    print $log_fh "$date - $Message2Log\n";
    close($log_fh);
}

sub run_with_spinner {
    my ($label, $coderef) = @_;
    return $coderef->() unless -t STDOUT;
    my $pid = fork;
    return $coderef->() if !defined $pid;
    if ($pid == 0) {
        $| = 1;
        my @chars = qw(| / - \\);
        my $i = 0;
        while (1) {
            print YELLOW "\r [ $chars[$i] ] $label..." unless( $cron );
            $i = ($i + 1) % @chars;
            select(undef, undef, undef, 0.15);
        }
        exit;
    }
    $| = 1;
    my $result = $coderef->();
    kill 'TERM', $pid;
    waitpid($pid, 0);
    print "\r  \r" unless( $cron );
    print_header( " [ $checkmark " . BRIGHT_CYAN "] " . GREEN "$label....") unless( $cron );
    return $result;
}

# Cpanel::SafeRun::Timed::timedsaferun() does not suppress the child
# process's STDERR - it inherits the script's STDERR directly. Many of
# the external commands this script shells out to (xfs_info against a
# non-XFS mount, find over paths that don't exist, grep against a
# /proc/<pid>/environ file for a process that has already exited,
# apt-key's deprecation notice, etc.) print expected/benign warnings
# there, which are not useful to the person running a scan. Wrap the
# call so that noise is discarded for the duration of just this one
# command, and STDERR is always restored afterwards - unlike closing
# STDERR outright, which would silence it (and any real error output)
# for the rest of the script's run.
sub run_quiet {
    my (@args) = @_;
    my $save_stderr_fh;
    unless ( open( $save_stderr_fh, '>&STDERR' ) ) {
        return Cpanel::SafeRun::Timed::timedsaferun(@args);
    }
    unless ( open( STDERR, '>', '/dev/null' ) ) {
        open( STDERR, '>&', $save_stderr_fh );
        return Cpanel::SafeRun::Timed::timedsaferun(@args);
    }
    my $result = Cpanel::SafeRun::Timed::timedsaferun(@args);
    open( STDERR, '>&', $save_stderr_fh );
    close($save_stderr_fh);
    return $result;
}

sub userscan {
    my $lcUserToScan = shift;
    my $RealHome     = Cpanel::PwCache::gethomedir($lcUserToScan);
    if ( !( -e ("$RealHome") ) ) {
        print_warn("$lcUserToScan has no /home directory!");
        logit( $lcUserToScan . " has no /home directory!" );
        return;
    }
    my $pubhtml = "public_html";
    if ($customdir) {
        # Basic sanitization: --customdir must be a simple relative path
        # component under the user's homedir. Reject anything that looks
        # like it is trying to break out of the homedir or smuggle shell
        # metacharacters into later commands.
        if ( $customdir =~ m{\.\.} || $customdir =~ m{[^A-Za-z0-9._/\-]} ) {
            print_warn("Ignoring --customdir value because it contains invalid or unsafe characters");
            logit("Ignoring unsafe --customdir value supplied on the command line");
        }
        elsif ( -e "$RealHome/$customdir" ) {
            $pubhtml = $customdir;
        }
    }
    run_with_spinner('Checking for symlink hacks', sub {
    logit( "Checking for symlink hacks in " . $RealHome . "/" . $pubhtml );
    my @symlinks;
    my @conffiles =
      qw( functions.php confic.php db.php wp-config.php configuration.php conf_global.php Settings.php config.php settings.php settings.inc.php submitticket.php );
    my $conffile;
    my $headerprinted = 0;
    my $hp1           = 0;
    my $hp2           = 0;

    foreach $conffile (@conffiles) {
        chomp($conffile);
        my $findit = run_quiet( 0, 'find', "$RealHome/$pubhtml", '-type', 'l', '-lname', "$HOMEDIR/*/$pubhtml/$conffile", '-ls' );
        push @symlinks, $findit unless( ! $findit );
    }
    my $headerprinted = 0;
    my $hp1           = 0;
    my $hp2           = 0;
    foreach my $symlink (@symlinks) {
        my ( $symUID, $symGID, $link, $pointer, $realpath ) = ( split( /\s+/, $symlink ) )[ 5, 6, 11, 12, 13 ];
        my ( $SLfilename, $SLdir ) = fileparse($link);
        next if ( $SLdir =~ m{/home/virtfs} );
        push @SUMMARY, YELLOW "> Found symlink hacks under $SLdir" unless ($headerprinted);
        $headerprinted = 1;
        my $fStat = stat($realpath);
        if ( -e _ ) {
            if ( $symUID eq "root" or $symGID eq "root" ) {
                if ( $hp1 == 0 ) {
                    push( @SUMMARY, expand( CYAN "\t\\_ root owned symlinks " . BOLD RED "(should be considered root compromised!): ") );
                    $hp1 = 1;
                }
                push( @SUMMARY, expand( "\t\t\\_ " . MAGENTA $link . " " . $pointer . " " . $realpath) );
            }
            else {
                if ( $hp2 == 0 ) {
                    push( @SUMMARY, expand( CYAN "\t\\_ User owned ($symUID) symlinks: " ) );
                    $hp2 = 1;
                }
                push( @SUMMARY, expand( "\t\t\\_ " . MAGENTA $link . " " . $pointer . " " . $realpath) );
            }
        }
    }
    });

    run_with_spinner('Checking for suspicious PHP files', sub {

    # check for suspicious PHP files
    my $files = run_quiet( 0, 'find', "$RealHome/$pubhtml", '-maxdepth', '3', '-type', 'f', '-name', '*.php', '-newer', '/etc/passwd', '-size', '-500k' );
    my @files = split /\n/, $files;
    my %bad_php_patterns = (
            eval_encoded => qr/eval\s*\(\s*base64_decode/i,
            system_cmd   => qr/system\s*\(\s*\$_|shell_exec\s*\(\s*\$_|passthru\s*\(\s*\$_|exec\s*\(\s*\$_/i,
            file_manip   => qr/file_put_contents\s*\(\s*\$_|fwrite\s*\(\s*\$_/i,
            obfuscated   => qr/gzinflate\s*\(\s*base64_decode|str_rot13\s*\(\s*base64_decode|preg_replace\s*\(\s*['"][^'"]*\/e['"]|create_function\s*\(\s*['"][^'"]*\$_/i,
            backconnect  => qr/(?:fsockopen|pfsockopen|stream_socket_client)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i,
            c99_shell    => qr/\bc99\b|\bc100\b|\br57\b|\bshell\.php\b|\bcmd\.php\b|\bwso\b|\bwebshell\b/i,
            gluttonphp   => qr/l0ader_shell/,
    );
    my $showHeader=0;
    for my $f (@files) {
        chomp $f;
        next unless $f;
        next unless -f $f && -r _;
        next if $f =~ m{/(wp-content/(?:plugins|themes)/|vendor/|vendor_prefixed/|jetpack_vendor/)};
        if (open my $fh, '<', $f) {
            my $content = do { local $/; <$fh> };
            close $fh;
            for my $type (keys %bad_php_patterns) {
                if ($content =~ $bad_php_patterns{$type}) {
                    push @SUMMARY, "> Found possible suspicious PHP file " . CYAN "Could be false-positive [Please check]" unless( $showHeader );
                    $showHeader=1;
                    push @SUMMARY, expand( WHITE "\t\\_ $f [ " . YELLOW $type . " ]");
                    last;
                }
            }
        }
    }
    });

    run_with_spinner('Checking crontab and .bashrc for suspicious entries', sub {

    # Check users crontab for suspicious entries.
    my @susp_cron_strings;
    my $susp_crons_ref = get_suspicious_cron_strings();
    push @susp_cron_strings, @$susp_crons_ref;
    my $usercrontab = Cpanel::SafeRun::Errors::saferunnoerror( 3, 'crontab', '-l', '-u', "$lcUserToScan" );
    my @usercrontab = split /\n/, $usercrontab;
    my %suspicious_cron = (
        downloads    => qr/\b(wget|curl)\b.*\|\s*(bash|sh|perl|python)/i,
        execution    => qr/(?:base64|xxd)\s+.*-d/i,
        c2           => qr/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*(?:bash|sh|perl|curl|wget)/i,
        persistence  => qr/^\s*\@reboot\s+(?:bash|sh|perl|python)\s+\/tmp/i,
    );

    foreach my $susp_cron_string (@susp_cron_strings) {
        chomp($susp_cron_string);
        foreach my $crontab_line (@usercrontab) {
            chomp($crontab_line);
            next if $crontab_line =~ /^#/ || $crontab_line =~ /^\s*$/;
            for my $type (keys %suspicious_cron) {
                if ($crontab_line =~ $suspicious_cron{$type}) {
                    push @SUMMARY, "> Suspicious cron found for $lcUserToScan: $crontab_line";
                    last;
                }
            }
            next unless( $crontab_line =~ m{\Q$susp_cron_string\E} );
            my $isCommented = ( substr( $crontab_line,0,1) eq "#" ) ? 1 : 0;
            my ($cmd) = (split( /\s+/, $crontab_line))[5];
            push @SUMMARY, "> $lcUserToScan crontab contains a suspicious entry that should be investigated";
            push @SUMMARY, expand( CYAN "\t\\_ $cmd" );
            push @SUMMARY, expand( BLUE "\t\\_ Might be commented out." ) if ( $isCommented );
        }
    }
    # check users .bashrc file - CX-590
    if ( -s "$HOMEDIR/$lcUserToScan/.bashrc" ) {
        my @usersbashrc = run_quiet(2, 'cat', "$HOMEDIR/$lcUserToScan/.bashrc" );
        foreach my $susp_cron_string (@susp_cron_strings) {
            chomp($susp_cron_string);
            if ( grep { /\Q$susp_cron_string\E/ } @usersbashrc ) {
                push @SUMMARY, "> Suspicious entry found within users .bashrc file [ $HOMEDIR/$lcUserToScan/.bashrc ]";
            }
        }
    }
    });

    run_with_spinner('Checking for suspicious ssh keys...', sub {
        if ( -s "$HOMEDIR/$lcUserToScan/.ssh/authorized_keys" ) {
            @susp_authkeys = get_susp_authkeys();
            my $keysfile = "$HOMEDIR/$lcUserToScan/.ssh/authorized_keys";
            open( my $fh, '<', $keysfile ) or return;
            while( <$fh> ) {
                chomp( $_ );
                my $found = look_for_key($_);
                if ( $found ) {
                    push @SUMMARY, "> Found a suspicious autheky within $keysfile";
                    push @SUMMARY, expand("\t\\_ " . CYAN "$_");
                }
            }
            close($fh);
        }
    });

    run_with_spinner('Checking for shadow.roottn.bak hack variants', sub {
    # Check for shadow.roottn.bak hack variants
    my $shadow_roottn_baks = run_quiet( 0, 'find', "$RealHome/etc", '-name', 'shadow\.*', '-print' ) unless ( !-d "$RealHome/etc" );
    if ($shadow_roottn_baks) {
        my @shadow_roottn_baks = split "\n", $shadow_roottn_baks;
        my $showHeader=0;
        foreach $shadow_roottn_baks (@shadow_roottn_baks) {
            push @SUMMARY, "> Found the following directories containing possible variant of the shadow.roottn.bak hack:" unless( $showHeader);
            push @SUMMARY, expand( MAGENTA "\t \\_ See: https://github.com/bksmile/WebApplication/blob/master/smtp_changer/wbf.php") unless( $showHeader);
            $showHeader=1;
            chomp($shadow_roottn_baks);
            next if ( $shadow_roottn_baks =~ m{shadow.png|shadow.lock|/home/virtfs} );
            push @SUMMARY, expand( CYAN "\t\t\\_ " . $shadow_roottn_baks );
        }
    }
    # CX-395 new roottn check
    my $chk_shadow_for_roottn = run_quiet( 0, 'find', $RealHome, '-name', 'shadow' );
    my @chk_shadow_for_roottn = split /\n/, $chk_shadow_for_roottn;
    my $found_roottn = "";
    my $showHeader=0;
    foreach my $file( @chk_shadow_for_roottn ) {
        $found_roottn = run_quiet( 0, 'egrep', '\$roottn\$', $file );
        if ( $found_roottn ) {
            push @SUMMARY, "> Found evidence of shadow.roottn hack in $file" unless( $showHeader );
            push @SUMMARY, expand( MAGENTA "\t \\_ See: https://github.com/bksmile/WebApplication/blob/master/smtp_changer/wbf.php") unless( $showHeader );
            $showHeader=1;
            push @SUMMARY, expand( CYAN "\t\t\\_ " . $file . YELLOW " [ Check with " . BLUE "egrep '\\\$roottn\\\$' " . $file . YELLOW " ]" ) if ( $found_roottn );
            $found_roottn = "";
        }
    }
    });

    run_with_spinner('Checking for AnonymousF0x/SMTPF0x indicators', sub {

    # Check cgi-bin directory for suspicious bash script
    if ( -e ("$RealHome/$pubhtml/cgi-bin/jarrewrite.sh") ) {
        push @SUMMARY,
"> Found suspicious bash script $RealHome/$pubhtml/cgi-bin/jarrewrite.sh";
    }

    # Check for wp-rest-api class (not normal)
    if ( -e ("$RealHome/$pubhtml/class-wp-rest-api.php") ) {
        push @SUMMARY,
"> Found suspicious class in $RealHome/$pubhtml/class-wp-rest-api.php";
    }

    # SMTPF0x/AnonymousF0x checks
    if ( -e ("$RealHome/.anonymousFox") ) {
        push @SUMMARY, "> Found suspicious file $RealHome/.anonymousFox";
    }

    if ( -e ("$RealHome/etc/shadow") ) {
        open( my $fh, '<', "$RealHome/etc/shadow" );
        while ( <$fh> ) {
            if ( $_ =~ m{anonymousfox-|smtpf0x-|anonymousfox|smtp} ) {
                push @SUMMARY, "> Found suspicious smtpF0x user in " . CYAN "$RealHome/etc/shadow" . YELLOW " file";
                last;
            }
        }
        close($fh);
    }
    if ( -d ("$RealHome/$pubhtml/ConfigF0x") ) {
        push @SUMMARY,
          "> Found suspicious ConfigFox directory in $RealHome/$pubhtml/";
    }
    if ( -e ("$RealHome/.cpanel/.contactemail") ) {
        open( my $fh, '<', "$RealHome/.cpanel/.contactemail" );
        while ( <$fh> ) {
            if ( $_ =~ m{anonymousfox-|smtpf0x-|anonymousfox|smtpf} ) {
                push @SUMMARY, "> Found suspicious smtpF0x user in " . CYAN "$RealHome/.cpanel/.contactemail" . YELLOW " file";
                last;
            }
        }
        close($fh);
    }
    find( { wanted => \&smtpfoxhacks, }, "$RealHome/etc/");

    my @smtpF0x_files = qw( F.py f.php llsjxdcr.php mblircic.php vfmuqyvp.php bkV7.txt );
    foreach my $smtpF0xFile(@smtpF0x_files) {
        chomp($smtpF0xFile);
        if ( -e "$RealHome/$smtpF0xFile" || -e "$RealHome/$pubhtml/$smtpF0xFile" ) {
            my $outputline=run_quiet( 0, 'find', $RealHome, '-name', $smtpF0xFile );
            chomp($outputline);
            push @SUMMARY, "> Found suspicious smtpF0x/AnonymousF0x file: " . CYAN $outputline;
        }
    }
    });

    # Check for suspicious directory/files under users homedir - SOP-1144
    run_with_spinner("Checking for suspicious directory/files under $RealHome", sub {
        my $suspdir=run_quiet( 0, 'find', $RealHome, '-type', 'd', '-name', '.sysd-private-*' );
        my @suspdir=split /\n/, $suspdir;
        my @files=qw( .nm.conf .nm-dog.sh .nm-helper .nm-state );
        my $showHeader=0;
        foreach my $dir (@suspdir) {
            push @SUMMARY, "> Found suspicious directory (possibly php2shell infection)" unless( $showHeader );
            $showHeader=1;
            push @SUMMARY, RED "\t\\_ $dir";
            foreach my $file(@files) {
                if ( -f "$dir/$file" ) {
                    push @SUMMARY, CYAN "\t\t\\_ $dir/$file";
                }
            }
        }
    });

    run_with_spinner('Checking .well-known directory for suspicious php scripts', sub {

    # Check for php scripts within the SSL DCV check directories.
    use Path::Iterator::Rule;
    my $rule          = Path::Iterator::Rule->new;
    my $it            = $rule->iter("$RealHome/$pubhtml/.well-known");
    my $headerprinted = 0;
    while ( my $file = $it->() ) {
        next if ( $file eq "." or $file eq ".." );
        next unless ( "$file" =~ m/\.php$/ );
        if ( $headerprinted == 0 ) {
            push( @SUMMARY,
                YELLOW
                  "> Found php script under $RealHome/$pubhtml/.well-known" );
            $headerprinted = 1;
        }
        push( @SUMMARY, expand( CYAN "\t\\_ $file" ) );
    }
    });

    run_with_spinner("Checking for files not owned by $lcUserToScan within $RealHome", sub {
        my $files_owned_by_another_user = Cpanel::SafeRun::Timed::timedsaferun( 0, 'find', $RealHome, '-not', '-user', $lcUserToScan );
        my @files_owned_by_another_user = split /\n/, $files_owned_by_another_user;
        my $reported_unowned_files = 0;
        foreach my $file ( @files_owned_by_another_user ) {
            chomp( $file);
            next if ( $file =~ m/\.cpanel|\.cagefs|\.ftpquota|lscache|ea-podman/ );
            my $fileinfo = Cpanel::SafeRun::Timed::timedsaferun( 0, 'stat', '-c', "User-Group: %U-%G / Size: %s / Type: %F / Created: %w", $file );
            chomp($fileinfo);
            next if ( $fileinfo =~ m/UNKNOWN/ );
            push @SUMMARY, "> Found files not owned by $lcUserToScan within $RealHome" unless ( $reported_unowned_files );
            push @SUMMARY, expand( CYAN "\t\\_ $file" );
            push @SUMMARY, expand( YELLOW "\t\t\\_ $fileinfo");
            $reported_unowned_files = 1;
        }
        push @SUMMARY, "\n" if ( $reported_unowned_files );
    });

    run_with_spinner('Checking for .sorry ransomware', sub {

    # Check for .sorry ransomware at user level
    my $sorryfound = run_quiet( 0, 'find', $RealHome, '-xdev', '-maxdepth', '3', '-name', "*.sorry", '-print' );
    my @sorryfound = split /\n/, $sorryfound;
    my $max_detected=5;
    my $cnt=0;
    if ( $sorryfound ) {
        push( @SUMMARY, "> $RealHome has evidence of .sorry ransomware Listing up to the first " . CYAN $max_detected );
        foreach $sorryfound (@sorryfound) {
            chomp($sorryfound);
            push( @SUMMARY, expand( CYAN "\t\\_ $sorryfound" ) ) unless( $cnt >= $max_detected );
            $cnt++;
        }
    }
    });

    run_with_spinner('Checking for deprecated/sensitive files (.accesshash, .my.cnf, .env)', sub {

    # Check for accesshash file in homedir
    logit( "Checking for deprecated .accesshash file in " . $RealHome );
    if ( -e ("$RealHome/.accesshash") ) {

        push( @RECOMMENDATIONS,
"> Found $RealHome/.accesshash file! - Consider using API Tokens instead"
        );
        logit(
"Found $RealHome/.accesshash file! - Consider using API Tokens instead"
        );
    }

    # Check for .my.cnf file in homedir.
    logit( "Checking for deprecated .my.cnf file in " . $RealHome );
    if ( -e ("$RealHome/.my.cnf") ) {

        push( @RECOMMENDATIONS,
"> Found $RealHome/.my.cnf file! - Deprecated and no longer used or needed. Consider removing!"
        );
        logit(
"Found $RealHome/.my.cnf file! - Deprecated and no longer used or needed. Consider removing!"
        );
    }

    # Check for .env file in homedir
    logit( "Checking for .env file in " . $RealHome );
    if ( -e ("$RealHome/.env") ) {

        push( @RECOMMENDATIONS,
"> Found $RealHome/.env file! - May contain passwords for MySQL. Consider removing!"
        );
        logit(
"Found $RealHome/.env file! - May contain passwords for MySQL. Consider removing!"
        );
    }
    });

    run_with_spinner('Checking secure log and password change history', sub {

    check_secure_log( $lcUserToScan );
    get_user_pass_changes( $lcUserToScan );
    get_usernotifications_passwd_changes( $lcUserToScan );
    });

    run_with_spinner('Checking for Troldesh ransomware and Stealrat botnet', sub {

    # Check for Troldesh Ransomware
    logit("Checking for for Troldesh Ransomware");
    my $pkidir  = "$RealHome/$pubhtml/.well-known/pki-validation";
    my $acmedir = "$RealHome/$pubhtml/.well-known/acme-challenge";
    my @files =
      qw( error_log ins.htm msg.jpg msges.jpg reso.zip rolf.zip stroi-invest.zip thn.htm freshtools.net.php );
    my $pkitroldesh_ransomware  = 0;
    my $acmetroldesh_ransomware = 0;
    my $fullpath;

    if ( -e $pkidir ) {
        for my $file (@files) {
            $fullpath = $pkidir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                $pkitroldesh_ransomware = 1;
                last;
            }
        }
    }
    if ($pkitroldesh_ransomware) {
        push( @SUMMARY, "> Found evidence of Troldesh Ransomware in $pkidir" );
    }
    if ( -e $acmedir ) {
        for my $file (@files) {
            $fullpath = $acmedir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                $acmetroldesh_ransomware = 1;
                last;
            }
        }
    }
    if ($acmetroldesh_ransomware) {
        push( @SUMMARY, "> Found evidence of Troldesh Ransomware in $acmedir" );
    }

    # stealrat botnet
    logit("Checking for Stealrat botnet");
    @files =
      qw( sm13e.php sm14e.php ch13e.php Up.php Del.php Copy.php Patch.php Bak.php );
    for my $file (@files) {
        $fullpath = "$RealHome/$pubhtml/" . $file;
        stat $fullpath;
        if ( -f _ and not -z _ ) {
            push( @SUMMARY, "> Found evidence of stealrat botnet" );
            push( @SUMMARY, expand( CYAN "\t\\_ $fullpath" ) );
        }
    }
    });

    run_with_spinner('Checking for RotaJakiro backdoor and malicious plugin folders', sub {

    logit("Checking for RotaJakiro backdoor");
    if ( -e "$RealHome/.gvfsd/.profile/gvfsd-helper" ) {
        push( @SUMMARY,
"> Found possible malicious RotaJakiro backdoor at $RealHome/.gvfsd/.profile/gvfsd-helper"
        );
    }
    if ( -e "$RealHome/.dbus/sessions/session-dbus" ) {
        push( @SUMMARY,
"> Found possible malicious RotaJakiro backdoor at $RealHome/.dbus/sessions/session-dbus"
        );
    }
    if ( -e "$RealHome/.X11/X0-lock" ) {
        push( @SUMMARY,
"> Found possible malicious RotaJakiro backdoor at $RealHome/.X11/X0-lock"
        );
    }
    if ( -e "$RealHome/.X11/.X11-lock" ) {
        push( @SUMMARY,
"> Found possible malicious RotaJakiro backdoor at $RealHome/.X11/.X11-lock"
        );
    }
    if ( -e "$RealHome/$pubhtml/wp-content/plugins/supersociall" ) {
        push( @SUMMARY,
"> Found possible malicious WordPress plugin in $RealHome/$pubhtml/wp-content/plugins/supercociall/"
        );
    }
    if ( -e "$RealHome/$pubhtml/wp-content/plugins/quark-router-cue" ) {
        push( @SUMMARY,
"> Found possible malicious WordPress plugin in $RealHome/$pubhtml/wp-content/plugins/quark-router-cue/"
        );
    }
    if ( -e "$RealHome/$pubhtml/wp-content/cache/ec9cb6a5.php" ) {
        push( @SUMMARY,
"> Found possible malicious WordPress plugin in $RealHome/$pubhtml/wp-content/cache/ec9cb6a5.php/"
        );
    }
    if ( -e "$RealHome/$pubhtml/wp-content/da375e27.zip" ) {
        push( @SUMMARY,
"> Found possible malicious WordPress plugin in $RealHome/$pubhtml/wp-content/da375e27.zip"
        );
    }
    if ( -e "$RealHome/$pubhtml/wp-content/plugins/blockspluginn" ) {
        push( @SUMMARY,
"> Found possible malicious WordPress plugin in $RealHome/$pubhtml/wp-content/plugins/blockpluginn/"
        );
    }
    # if a file under plugins folder contains: {adjective}-{noun}-{noun}-{4hex}, flag it as suspicious.
    my $regex = '^[a-z]+-[a-z]+-[a-z]+-[0-9a-f]{4}$';
    if ( -e "$RealHome/$pubhtml/wp-content/plugins" ) {
        my $allplugins = run_quiet( 0, 'find', "$RealHome/$pubhtml/wp-content/plugins", '-maxdepth', '1', '-type', 'd' );
        my @allplugins = split /\n/, $allplugins;
        my $showHeader=0;
        foreach my $file(@allplugins) {
            chomp($file);
            my $basefile=basename($file);
            my $dir=dirname($file);
            if ( $basefile =~ m/$regex/ ) {
                push( @SUMMARY, "> Found possible malicious WordPress malware in plugin folder [" . WHITE $dir . YELLOW "]") unless( $showHeader );
                $showHeader=1;
                push( @SUMMARY, expand( CYAN "\t\\_ $basefile" ));
            }
        }
    }

    # Check for malware in MU-Plugins.
    #
    # The old approach matched a hardcoded list of known-bad filenames,
    # which had to be edited by hand every time the malware family rotated
    # its file names (which it does constantly). Instead, inspect the
    # actual names and contents of every PHP file under each mu-plugins
    # directory for high-signal malicious indicators. This is name agnostic,
    # so no @files array upkeep is required, and it also catches the
    # "fake plugin" dropped into mu-plugins that the SC family duplicates
    # into wp-content/plugins.
    my %mu_bad_patterns = (
        'encoded eval'    => qr/eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|stripslashes)/i,
        'base64+gzip'     => qr/(?:gzinflate|gzuncompress|gzdecode)\s*\(\s*base64_decode/i,
        'preg_replace /e' => qr/preg_replace\s*\(\s*['"][^'"]*\/e['"]/i,
        'create_function' => qr/create_function\s*\(\s*['"][^'"]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)/i,
        'shell via input' => qr/(?:system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*\$_/i,
        'write via input' => qr/file_put_contents\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|fwrite\s*\(\s*\$_/i,
        'opcache refresh' => qr/opcache_invalidate\s*\(/i,
        'shared memory'   => qr/\bshm_(?:attach|op_open)\b|shmop_open\s*\(/i,
        'SC marker'       => qr/\bSC_[A-Za-z0-9_]+\b/,
        'db trigger'      => qr/CREATE\s+TRIGGER\b.*?\bINSERT\b/is,
        'prepend marker'  => qr/auto_(?:prepend|append)_file/i,
    );

    my $allmuplugs = run_quiet( 0, 'find', "$RealHome/$pubhtml", '-maxdepth', '5', '-type', 'd', '-name', 'mu-plugins' );
    my @allmuplugs = grep { length } split /\n/, $allmuplugs;

    # Hash every regular plugin file once so we can spot the SC
    # "duplicate copy" trick (identical payload in mu-plugins and plugins).
    my %plugin_hashes;
    foreach my $muplugins_path (@allmuplugs) {
        my $plugin_root = $muplugins_path;
        $plugin_root =~ s{/mu-plugins/?$}{/plugins};
        next unless -d $plugin_root;
        my $allplugins = run_quiet( 0, 'find', $plugin_root, '-maxdepth', '3', '-type', 'f', '-name', '*.php' );
        foreach my $pfile ( grep { length } split /\n/, $allplugins ) {
            next unless -f $pfile && -r _;
            open my $pfh, '<', $pfile or next;
            local $/;
            my $pdata = <$pfh>;
            close $pfh;
            $plugin_hashes{ sha256_hex($pdata) } = $pfile if defined $pdata;
        }
    }

    # Legacy known-bad filename list, retained as a supplementary signal
    # "just in case". Detection no longer depends on this list (the
    # heuristics above are sufficient), so it does not need to be kept up
    # to date - it is only an extra safety net for the names seen so far.
    my %mu_known_names = map { $_ => 1 } qw(
        redirect.php index.php custom-js-loader.php hyper-publisher-tap.php
        flex-engine-dex.php media-component-ink.php prime-options-cue.php
        site-compat-layer.php 82048166.php wp-index.php widget-cache.php
        quark-router-cue.php wp-sec.php hyper-engine-kit.php
    );

    my $mu_header = 0;
    foreach my $muplugins_path (@allmuplugs) {
        chomp( $muplugins_path );
        my $mufiles = run_quiet( 0, 'find', $muplugins_path, '-maxdepth', '2', '-type', 'f', '-name', '*.php' );
        foreach my $file ( grep { length } split /\n/, $mufiles ) {
            chomp( $file );
            next unless -f $file && -r _;
            my $basefile = basename($file);
            my $reason;

            # Suspicious randomised / hidden loader names
            if ( $basefile =~ m/^\.[^\/]+\.php$/ ) {
                $reason = 'hidden (dot-prefixed) PHP loader';
            }
            elsif ( $basefile =~ m/^[0-9a-f]{8,}\.php$/i ) {
                $reason = 'randomised hex filename';
            }
            elsif ( $basefile =~ m/^[a-z]+-[a-z]+-[a-z]+-[0-9a-f]{4}\.php$/ ) {
                $reason = 'randomised slug filename';
            }
            elsif ( $mu_known_names{$basefile} ) {
                $reason = 'known malicious filename';
            }

            unless ( $reason ) {
                open my $mfh, '<', $file or next;
                local $/;
                my $mdata = <$mfh>;
                close $mfh;
                if ( defined $mdata ) {
                    for my $type ( keys %mu_bad_patterns ) {
                        if ( $mdata =~ $mu_bad_patterns{$type} ) {
                            $reason = $type;
                            last;
                        }
                    }
                    if ( !$reason && $plugin_hashes{ sha256_hex($mdata) } ) {
                        $reason = 'duplicate of plugin copy (fake-plugin redundancy)';
                    }
                }
            }

            next unless $reason;
            push( @SUMMARY, "> Found possible malicious WordPress malware in mu-plugins folder [ " . WHITE $basefile . YELLOW " - " . $reason . " ]" ) unless( $mu_header );
            $mu_header = 1;
            push( @SUMMARY, expand( CYAN "\t\\_ $file" ) );
        }
    }
    });

    run_with_spinner('Checking for suspicious .user.ini files containing auto_prepend_file or auto_append_file', sub {

    # A WordPress site shouldn't use or need .user.ini files (especially if
    # they contain auto_prepend_file / auto_append_file, which the SC family
    # abuses to run a loader before every request in the directory tree).
    my $susp_user_ini = run_quiet( 0, 'find', $RealHome, '-type', 'f', '-name', '.user.ini', '-not', '-path', '/home/virtfs/*' );
    my @susp_user_ini = grep { length } split /\n/, $susp_user_ini;
    my $showHeader = 0;
    foreach my $file ( @susp_user_ini ) {
        chomp( $file );
        my $found = run_quiet( 0, 'grep', '-E', 'auto_prepend_file|auto_append_file', $file );
        next unless $found;
        push( @SUMMARY, YELLOW "> [SECURITY ISSUE] auto_prepend_file or auto_append_file found within " . WHITE $file ) unless( $showHeader );
        $showHeader = 1;
        push( @SUMMARY, expand( MAGENTA "\t\\_ $found" ) );
    }
    });

    run_with_spinner('Checking for SC WordPress malware indicators', sub {

    # SC WordPress malware family (Sucuri, September 2026): a self-healing
    # mesh of loaders, drop-ins, a fake plugin and off-disk persistence.
    # https://blog.sucuri.net/2026/09/sc-wordpress-malware-a-self-healing-mesh-of-loaders-drop-ins-and-a-blockchain-controlled-backdoor.html
    my $scroot = "$RealHome/$pubhtml";

    # 1. auto_prepend_file / auto_append_file in .user.ini, php.ini or .htaccess.
    #    SC points these at a hidden dot-prefixed PHP loader.
    my $sc_ini = run_quiet( 0, 'find', $scroot, '-maxdepth', '6', '-type', 'f', '(', '-name', '.user.ini', '-o', '-name', 'php.ini', '-o', '-name', '.htaccess', ')' );
    my $sc_ini_header = 0;
    foreach my $file ( grep { length } split /\n/, $sc_ini ) {
        chomp( $file );
        my $found = run_quiet( 0, 'grep', '-E', 'auto_prepend_file|auto_append_file', $file );
        next unless $found;
        push( @SUMMARY, "> [SC Malware] auto_prepend/append directive found in config file " . WHITE $file ) unless( $sc_ini_header );
        $sc_ini_header = 1;
        push( @SUMMARY, expand( MAGENTA "\t\\_ $found" ) );
        if ( $found =~ m{auto_(?:prepend|append)_file\s*=\s*["']?(?:[^\s"']*/)?\.([A-Za-z0-9_.-]+\.php)} ) {
            push( @SUMMARY, expand( CYAN "\t\\_ prepend/append target is a hidden file: .$1" ) );
        }
    }

    # 2. Malicious drop-ins: db.php and advanced-cache.php carrying SC
    #    markers, gzip+base64 payloads or shared-memory rebuild logic.
    my %sc_dropin_patterns = (
        'SC marker'       => qr/\bSC_[A-Za-z0-9_]+\b/,
        'base64+gzip'     => qr/(?:gzinflate|gzuncompress|gzdecode)\s*\(\s*base64_decode/i,
        'shared memory'   => qr/\bshm_(?:attach|op_open)\b|shmop_open\s*\(/i,
        'opcache refresh' => qr/opcache_invalidate\s*\(/i,
        'auto prepend'    => qr/auto_(?:prepend|append)_file/i,
    );
    my $sc_dropin_header = 0;
    foreach my $rel ( 'wp-content/db.php', 'wp-content/advanced-cache.php' ) {
        my $path = "$scroot/$rel";
        next unless -f $path && -r _;
        open my $fh, '<', $path or next;
        local $/;
        my $data = <$fh>;
        close $fh;
        next unless defined $data;
        for my $type ( keys %sc_dropin_patterns ) {
            next unless $data =~ $sc_dropin_patterns{$type};
            push( @SUMMARY, "> [SC Malware] Suspicious $rel drop-in [ $type ]" ) unless( $sc_dropin_header );
            $sc_dropin_header = 1;
            push( @SUMMARY, expand( CYAN "\t\\_ $path" ) );
            last;
        }
    }

    # 3. Injected bounded block in the active theme's functions.php
    #    (fenced by begin/end markers) that rebuilds the fake plugin.
    my %sc_funcs_patterns = (
        'SC marker'       => qr/\bSC_[A-Za-z0-9_]+\b/,
        'base64+gzip'     => qr/(?:gzinflate|gzuncompress|gzdecode)\s*\(\s*base64_decode/i,
        'drop-in rebuild' => qr/file_put_contents\s*\([^)]*(?:db\.php|advanced-cache\.php|mu-plugins)/is,
        'auto prepend'    => qr/auto_(?:prepend|append)_file/i,
    );
    my $sc_funcs = run_quiet( 0, 'find', "$scroot/wp-content/themes", '-maxdepth', '2', '-type', 'f', '-name', 'functions.php' );
    my $sc_funcs_header = 0;
    foreach my $file ( grep { length } split /\n/, $sc_funcs ) {
        chomp( $file );
        next unless -f $file && -r _;
        open my $fh, '<', $file or next;
        local $/;
        my $data = <$fh>;
        close $fh;
        next unless defined $data;
        for my $type ( keys %sc_funcs_patterns ) {
            next unless $data =~ $sc_funcs_patterns{$type};
            push( @SUMMARY, "> [SC Malware] Suspicious block in theme functions.php [ $type ]" ) unless( $sc_funcs_header );
            $sc_funcs_header = 1;
            push( @SUMMARY, expand( CYAN "\t\\_ $file" ) );
            last;
        }
    }

    # 4. Hidden dot-prefixed PHP loaders sitting in wp-content next to the
    #    plainly named shim referenced by auto_prepend_file.
    my $sc_hidden = run_quiet( 0, 'find', "$scroot/wp-content", '-maxdepth', '1', '-type', 'f', '-name', '.*.php' );
    my $sc_hidden_header = 0;
    foreach my $file ( grep { length } split /\n/, $sc_hidden ) {
        chomp( $file );
        push( @SUMMARY, "> [SC Malware] Hidden dot-prefixed PHP loader found in wp-content" ) unless( $sc_hidden_header );
        $sc_hidden_header = 1;
        push( @SUMMARY, expand( CYAN "\t\\_ $file" ) );
    }

    # 5. ZIP restore bundle with a random hex name (wp-content, uploads, themes).
    my $sc_zips = run_quiet( 0, 'find', "$scroot/wp-content", '-maxdepth', '4', '-type', 'f', '-name', '*.zip' );
    my $sc_zip_header = 0;
    foreach my $file ( grep { length } split /\n/, $sc_zips ) {
        chomp( $file );
        next unless basename($file) =~ m/^[0-9a-f]{8,}\.zip$/i;
        push( @SUMMARY, "> [SC Malware] ZIP restore bundle with random hex name found" ) unless( $sc_zip_header );
        $sc_zip_header = 1;
        push( @SUMMARY, expand( CYAN "\t\\_ $file" ) );
    }

    # 6. Command & control hidden in public Ethereum RPC gateways.
    my $sc_eth = run_quiet( 0, 'grep', '-rIlE', '--include=*.php', 'mainnet\.infura\.io|cloudflare-eth\.com|rpc\.ankr\.com|ethereum\.publicnode\.com|rpc\.flashbots\.net|eth\.drpc\.org|1rpc\.io|rpc\.blastapi\.io|eth\.llamarpc\.com', "$scroot/wp-content" );
    my $sc_eth_header = 0;
    foreach my $file ( grep { length } split /\n/, $sc_eth ) {
        chomp( $file );
        push( @SUMMARY, "> [SC Malware] Possible command & control via public Ethereum RPC gateway" ) unless( $sc_eth_header );
        $sc_eth_header = 1;
        push( @SUMMARY, expand( CYAN "\t\\_ $file" ) );
    }

    });

    run_with_spinner('Checking domlogs for wp2shell compromise', sub {

    # Check for wp2shell lines in domlogs
    if ( -l "$RealHome/access-logs") {
        opendir my $dh, "$RealHome/access-logs";
        my @files = readdir( $dh );
        closedir( $dh );
        my $showHead=0;
        foreach my $file(@files) {
            next if ( $file eq "." or $file eq ".." );
            open( my $fh, '<', "$RealHome/access-logs/$file" );
            while( <$fh> ) {
                chomp;
                if ( $_ =~ m/wp-json\/batch\/v1|rest_route=\/batch\/v1/ && $_ =~ m/wp2shell/ && $_ =~m/ 200 / ) {
                    push @SUMMARY, YELLOW "> Possible wp2shell compromise found within the " . WHITE "$RealHome/access-logs/$file file" unless( $showHead );
                    $showHead=1;
                    push @SUMMARY, expand( CYAN "\t\\_ $_" );
                }
            }
        }
    }
    });

    run_with_spinner('Checking for malicious WordPress redirects and includes', sub {

    # Malicious WP Plugins - https://blog.sucuri.net/2020/01/malicious-javascript-used-in-wp-site-home-url-redirects.html
    logit("Checking for malicious WordPress plugins");

    # SOP-28 - look for massearchtraffic.top within fucntions.php file.
    my $massearchtraffic_malware = run_quiet( 0, 'find', "$RealHome", '-name', 'functions.php', '-not', '-path', "/home/virtfs/*", '-a', '-not', '-path', '*/[@.]*', '-exec', 'grep', 'massearchtraffic.top', '{}', '+' );
    my $showHeader=0;
    if ( $massearchtraffic_malware ) {
        push( @SUMMARY, "> Found malicious redirect URL within functions.php file" ) unless( $showHeader );;
        $showHeader=1;
        push( @SUMMARY, MAGENTA "\t\\_  $massearchtraffic_malware") if ( $massearchtraffic_malware );
    }

    my $susp_dir = run_quiet( 0, 'find', "$RealHome/$pubhtml", '-type', 'd', '-print' );
    my @susp_dir = split /\n/, $susp_dir;
    my $showHeader=0;
    foreach $susp_dir(@susp_dir) {
        chomp($susp_dir);
        if ( $susp_dir =~ m{wp-content/plugins/[a-zA-Z]{10}$} ) {
            push @SUMMARY, "> Found suspicious randomized 10 character directory name in a WordPress plugins folder:" unless( $showHeader );
            $showHeader=1;
            push @SUMMARY, expand( CYAN "\t\\_ $susp_dir" );
            if ( -e "$susp_dir/three-column-screen-layout.php" ) {
                push @SUMMARY, expand( MAGENTA "\t\t\\_ Also contains the " . WHITE "three-column-screen-layout.php" . MAGENTA " file." );
                push @SUMMARY, expand( MAGENTA "\t\t\\_ Likely related to the AnonymousF0x exploit" );
            }
        }
        if ( $susp_dir =~ m{wp-content/plugins/wp2shell_[0-9a-f]{8}$} ) {
            push @SUMMARY, "> Found suspicious directory name in a WordPress plugins folder:" unless( $showHeader );
            $showHeader=1;
            push @SUMMARY, expand( CYAN "\t\\_ $susp_dir" );
        }
    }

    # Check for malicious @include line in wp-config.php files
    my $wp_config_files = run_quiet( 0, 'find', "$RealHome/$pubhtml", '-type', 'f', '-name', 'wp-config.php', '-print' );
    my @wp_config_files = split /\n/, $wp_config_files;
    my $showHeader=0;;
    foreach my $wp_conffile(@wp_config_files) {
        chomp($wp_conffile);
        my $found = run_quiet( 0, 'grep', '-E', '^\@include', $wp_conffile );
        if ( $found ) {
            push @SUMMARY, "> Found suspicious \@include line within $wp_conffile";
            push @SUMMARY, expand( MAGENTA "\t\\_ $found" );
        }
    }
    });

    run_with_spinner('Checking for Legion malware indicators', sub {

    # Legion Malware - https://thehackernews.com/2023/05/legion-malware-upgraded-to-target-ssh.html
    my @files=qw( /.aws/credentials /_profiler/phpinfo /administrator/.env /api/.env /apps/.env /conf/.env /config/.env /config/aws.yml /core/Datavase/.env /core/app/.env /cron/.env /cronlab/.env /database/.env /debug/default/view.html /debug/default/view?panel=config /en/.env /exapi/.env /frontend/web/debug/default/view /lab/.env /laravel/.env /lib/.env /library/.env /psnlink/.env /saas/.env /sapi/debug/default/view /site/.env /sitemaps/.env /sites/all/libraries/mailchimp/.env /symfony/public/_profiler/phpinfo /tool/view/phpinfo.view.php /tool/view/phpinfo.view.php /wp-content/.env /tools/.env /uploads/.env /v1/.env /v2/.env /vendor/.env /web/.env /web/debug/default/view /wp-config.php-backup );
    my $showHeader=0;
    foreach my $file(@files) {
        chomp($file);
        next unless( -e "$RealHome/$pubhtml/$file" );
        push @SUMMARY, "> Found possible existence of Legion Malware in $RealHome/$pubhtml" unless( $showHeader );
        $showHeader=1;
        push @SUMMARY, expand( CYAN "\t\\_ $file" );
    }
    });

    run_with_spinner('Checking for malicious WordPress core files', sub {

    if ( -d "$RealHome/$pubhtml" ) {
        my $chk4ico = 0;
        my $chk4suspwp = 0;
        my @chk4ico;
        my @chk4suspwp;
        find( { wanted => \&wpchecks, }, "$RealHome/$pubhtml/");

        sub wpchecks {
            return if( -d $File::Find::name );
            if ( $File::Find::name =~ m{wp-includes} && $File::Find::name =~ m{.ico$} ) {
                $chk4ico = 1;
                push @chk4ico, $File::Find::name;
            }
            if ( $File::Find::name =~ m{wp-tmp.php|wp-feed.php|wp-vcd.php} ) {
                $chk4suspwp = 1;
                push @chk4suspwp, $File::Find::name;
                push( @SUMMARY, "> Found possible malicious WordPress files in $RealHome/$pubhtml directory.");
                foreach my $susp_wp_files_found (@chk4suspwp) {
                    chomp($susp_wp_files_found);
                    push( @SUMMARY, expand( WHITE "\t\\_ $susp_wp_files_found" ) );
                }
            }
        }
        if ($chk4ico) {
            push( @SUMMARY, "> Found possible malicious ico file(s) in $RealHome/$pubhtml/wp-includes directory." );
            foreach my $icoFound (@chk4ico) {
                chomp($icoFound);
                push( @SUMMARY, expand( WHITE "\t\\_ $icoFound" ) );
            }
        }
        if ( $chk4ico || $chk4suspwp ) {
            push @SUMMARY, " ";
            push(
                @SUMMARY,
                expand(
                    CYAN
"\t\\_ See: https://wordpress.org/support/topic/wordpress-hacked-strange-files-appears/"
                )
            );
            push(
                @SUMMARY,
                expand(
                    CYAN
"\t\\_ See: https://wordpress.org/support/article/faq-my-site-was-hacked/"
                )
            );
            push(
                @SUMMARY,
                expand(
                    CYAN
"\t\\_ See: https://wordpress.org/support/article/hardening-wordpress/"
                )
            );
        }
    }
    });

    run_with_spinner('Checking images/ico files for hidden malware', sub {

        logit("Checking images/ico files for hidden malware");
        # Check images and favicon.ico files for shellcode/malware
        sub extract_printable {
            my ($file) = @_;
            my $content = '';
            open( my $fh, '<:raw', $file ) or return '';
            while ( read( $fh, my $buf, 65536 ) ) {
                # Extract runs of printable ASCII (mimics `strings` behavior)
                $content .= join( "\n", ( $buf =~ /[ -~]{4,}/g ) );
            }
            close($fh);
            return $content;
        }

        my $cnt        = 0;
        my $showHeader = 0;
        my @hits;
        my $IMAGE_RE   = qr/\.(?:jpe?g|gif|png|ico)$/i;
        my $MALWARE_RE = qr/eval|function|String\.from|CharCode|<\?php|halt_compiler|bin.*bash/;

        find( { wanted => sub {
                return if -d $File::Find::name;
                return unless $File::Find::name =~ $IMAGE_RE;
                $cnt++;

                my $printable = extract_printable($File::Find::name);
                if ( $printable =~ $MALWARE_RE ) {
                    push @hits, $File::Find::name;
                }
            },
            no_chdir => 1,       # avoids chdir overhead per directory
        }, "$RealHome/$pubhtml/");
        if (@hits) {
            push @SUMMARY, "> Possible malware/shellcode injection found within the following files:";
            push @SUMMARY, CYAN "\t\\_ $_" for @hits;
        }
    });

    run_with_spinner('Checking for upload attempts for test123Cp.php malware file', sub {
        open( my $fh, '<:raw', $ACCESS_LOG ) or die "Cannot open log file '$ACCESS_LOG': $!\n";
        my $file_re = 'test123Cp.php';
        my $user_re = $lcUserToScan;
        my $showHeader = 0;
        while (my $line = <$fh>) {
            next unless $line =~ /\Q$file_re\E/;
            my @fields = split ' ', $line;
            my $f1  = defined $fields[0]  ? $fields[0]  : '';  # $1  - remote IP
            my $f3  = defined $fields[2]  ? $fields[2]  : '';  # $3  - username
            my $f4  = defined $fields[3]  ? $fields[3]  : '';  # $4  - timestamp "[dd/Mon...."
            my $f24 = defined $fields[23] ? $fields[23] : '';  # $24 - auth type
            my $f26 = defined $fields[25] ? $fields[25] : '';  # $26 - port
            my $out_line = "$f1 $f3 $f4 $f24 $f26";
            next unless $f3 =~ /$user_re/;
            push @SUMMARY, "> Found upload attempts of malware [ $file_re ] to $user_re account" unless( $showHeader );
            $showHeader = 1;
            push @SUMMARY, expand( WHITE "\t\\_ $out_line" );
        }
        close($fh);
    });

    run_with_spinner('Running Yara/grep scan on account files', sub {

    # Userscan using Yara
    if ( -d "$RealHome/$pubhtml" ) {
        logit("Running a user scan for $lcUserToScan");
        my $yara_available = check_for_yara();
        if ($yara_available) {
            my @yara_urls = qw( https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/php_webshell_rules.yara);
            logit("Downloading yara rules to $csidir");
            my @data;
            for my $URL (@yara_urls) {
                chomp($URL);
                my $response = HTTP::Tiny->new( verify_SSL => 1 )->get($URL);
                if ( $response->{success} ) {
                    my $yara_filename = basename($URL);
                    chomp($yara_filename);
                    if ( open( my $yarafile_fh, '>', "$csidir/$yara_filename" ) ) {
                        print $yarafile_fh $response->{content};
                        close($yarafile_fh);
                    }
                    push @data, "$csidir/$yara_filename"
                      if ( -e "$csidir/$yara_filename" );
                }
                else {
                    logit("Failed to download $URL");
                }
            }
            push @data, "/usr/local/maldetect/sigs/rfxn.yara"
              if ( -e "/usr/local/maldetect/sigs/rfxn.yara" );
            push @data, "/usr/local/cpanel/3rdparty/share/clamav/rfxn.yara"
              if ( -e "/usr/local/cpanel/3rdparty/share/clamav/rfxn.yara" );

            logit("Scanning $RealHome/$pubhtml... (Using the following YARA rules)");

            my ( @results, $results );
            foreach my $file (@data) {
                chomp($file);
                logit("Yara File: $file");
                $results .=
                  run_quiet( 0, 'yara', '-fwNr',
                    "$file", "$RealHome/$pubhtml" );
            }
            my @results   = split /\n/, $results;
            my $resultcnt = @results;
            if ( $resultcnt > 0 ) {
                push @SUMMARY,
"> A general Yara scan of the $lcUserToScan account found the following suspicious items...";
                foreach my $yara_result (@results) {
                    next if ( $yara_result =~ m{.yar|.yara|CSI|rfxn|.hdb|.ndb|csi.pl|modsec_vendor_configs|access_log|swpDSK|\.svg|\.json|\.pot|\.js|\.md} );
                    my ( $triggered_rule, $triggered_file, $triggered_string );
                    chomp($yara_result);
                    if ( substr( $yara_result, 0, 2 ) eq "0x" ) {
                        ($triggered_string) =
                          ( split( /: /, $yara_result ) )[1];
                    }
                    else {
                        ( $triggered_rule, $triggered_file ) =
                          ( split( '\s+', $yara_result ) );
                        $triggered_rule =~ s/_triggered//g;
                    }
                    if ( $triggered_rule =~ m/Rule_/ ) {
                        $triggered_string = YELLOW "See: " . BOLD BLUE "https://cpaneltech.ninja/cgi-bin/triggered.cgi?$triggered_rule";
                    }
                    my $ChangeDate;
                    my $ChangeDateStat = run_quiet( 3, 'stat', $triggered_file );
                    my @ChangeDateStat = split /\n/, $ChangeDateStat;
                    foreach my $line( @ChangeDateStat ) {
                        next unless( $line =~ m/Change: / );
                        ($ChangeDate) = ( split( /\./, $line ) );
                        last;
                    }
                    $ChangeDate =~ s/Change: //;

                    # check hash of $triggered_file against known256_hashes.txt
                    my ($sha256only) = (split(/\s+/,run_quiet( 0, 'sha256sum', "$triggered_file" )))[0];
                    my $knownHash  = known_sha256_hashes($sha256only);
                    my $susp_hash="";
                    if ($knownHash) {
                        $susp_hash = expand( CYAN "\n\t\t\\_ Has a hash " . GREEN . $sha256only . MAGENTA " known to be suspicious!" );
                    }
                    push @SUMMARY,
                        expand( "\t\\_ File: "
                      . MAGENTA $triggered_file
                      . YELLOW " looks suspicious. "
                      . GREEN "Changed on ["
                      . $ChangeDate . "] "
                      . $susp_hash . " "
                      . BOLD CYAN
                      "\n\t\t\\_ [Triggered: $triggered_rule] $triggered_string" )
                      unless ( $triggered_file =~ m/\.yar|\.yara|CSI|rfxn|\.hdb|\.ndb/ );
                }
            }
        }
    }
    });

    print_header('[ cPanel Security Investigator (UserScan) Complete! ]');
    logit('[ cPanel Security Investigator (UserScan) Complete! ]');
    print_normal('');
    logit("Creating summary");
    dump_summary();
    return;
}

sub check_for_symlinks {
    my $totUsers = Cpanel::Config::LoadUserDomains::counttrueuserdomains();
    return if $totUsers == 0;
    my @conffiles =
      qw( functions.php confic.php db.php wp-config.php configuration.php conf_global.php Settings.php config.php settings.php settings.inc.php submitticket.php );
    my @lname_args;
    foreach my $conffile (@conffiles) {
        push @lname_args, '-o' if @lname_args;
        push @lname_args, '-lname', "$HOMEDIR/*/$conffile";
    }
    my $findit = run_quiet( 0, 'find', $HOMEDIR, '-type', 'l', '(', @lname_args, ')', '-ls' );
    my @symlinks = $findit ? split( /\n/, $findit ) : ();

    my $headerprinted = 0;
    my $hp1           = 0;
    my $hp2           = 0;
    foreach my $symlink (@symlinks) {
        my ( $symUID, $symGID, $link, $pointer, $realpath ) = ( split( /\s+/, $symlink ) )[ 5, 6, 11, 12, 13 ];
        my ( $SLfilename, $SLdir ) = fileparse($link);
        next if ( $SLdir =~ m{/home/virtfs} );
        my $fStat = stat($realpath);
        next unless $fStat && -d _;
        push( @SUMMARY, YELLOW "> Found symlink hacks under $SLdir" ) unless ($headerprinted);
        $headerprinted = 1;
        if ( $symUID eq "root" or $symGID eq "root" ) {
            if ( $hp1 == 0 ) {
                push(
                    @SUMMARY,
                    expand(
                            CYAN "\t\\_ root owned symlink "
                          . BOLD RED
                          "(should be considered root compromised!): "
                    )
                );
                $hp1 = 1;
            }
            push(
                @SUMMARY,
                expand(
                        "\t\t\\_ "
                      . MAGENTA $link . " "
                      . $pointer . " "
                      . $realpath
                )
            );
        }
        else {
            if ( $hp2 == 0 ) {
                push( @SUMMARY,
                    expand( CYAN "\t\\_ User owned ($symUID) symlink: " ) );
                $hp2 = 1;
            }
            push(
                @SUMMARY,
                expand(
                        "\t\t\\_ "
                      . MAGENTA $link . " "
                      . $pointer . " "
                      . $realpath
                )
            );
        }
    }
}

sub check_for_sedexp {
    my $find_sedexp=run_quiet( 0, 'grep', '-srl', 'sedexp', '/dev/udev/' );
    return unless( $find_sedexp );
    push( @SUMMARY, YELLOW "> Found possible sedexp malware in /lib/udev directory");
    push( @SUMMARY, expand( "\t\\_ $find_sedexp" ));
}

sub check_for_accesshash {
    if ($allow_accesshash) {

        push( @RECOMMENDATIONS,
"> allow deprecated accesshash set in Tweak Settings - Consider using API Tokens instead."
        );
    }
    if ( -e ("/root/.accesshash") ) {

        push( @RECOMMENDATIONS,
"> Found /root/.accesshash file! - Consider using API Tokens instead"
        );
    }
}

sub check_if_symlink_protect_on {
    return unless( -e '/etc/apache2/conf/httpd.conf' );
    open( my $fh, '<', '/etc/apache2/conf/httpd.conf' );
    while( <$fh> ) {
        next unless( $_ eq 'SymlinkProtect Off' );
        push @RECOMMENDATIONS, expand( "Apache SymLinkProtection is disabled, recommendation is to enable this" );
        last;
    }
    close( $fh );
}

sub check_cookieipvalidation {
    my $resultJSON = get_whmapi1( 'get_tweaksetting', 'key=cookieipvalidation' );
    my $result = $resultJSON->{data}->{tweaksetting}->{value};
    if ( $result ne 'strict' ) {
        push @RECOMMENDATIONS, "> Cookie IP Validation isn't set to strict - Consider changing this in Tweak Settings.";
        return;
    }
}

sub check_xframe_content_headers {
    my $resultJSON = get_whmapi1( 'get_tweaksetting', 'key=xframecpsrvd' );
    my $result = $resultJSON->{data}->{tweaksetting}->{value};
    if ( !$result ) {
        push @RECOMMENDATIONS, "> X-Frame-Options and X-Content-Type-Options not enabled for cpsrvd - Consider enabling this in Tweak Settings.";
        return;
    }
}

sub check_for_deprecated {
    my $deprecated;
    my @DEPRECATED = qw(
      /usr/local/cpanel/cgi-sys/formmail.pl
      /usr/local/cpanel/cgi-sys/FormMail.cgi
      /usr/local/cpanel/cgi-sys/formmail.cgi
      /usr/local/cpanel/cgi-sys/FormMail-clone.cgi
      /usr/local/cpanel/cgi-sys/FormMail.pl
      /usr/local/cpanel/base/cgi-sys/guestbook.cgi
      /usr/local/cpanel/base/cgi-sys/Count.cgi
      /usr/local/cpanel/cgi-sys/mchat.cgi
      /usr/local/cpanel/cgi-sys/cgiecho
      /usr/local/cpanel/cgi-sys/cgiemail
    );

    foreach $deprecated (@DEPRECATED) {
        if ( -e ("$deprecated") ) {

            push( @RECOMMENDATIONS,
                "> Found deprecated software " . CYAN $deprecated);
        }
    }
}

sub check_sshd_config {
    no warnings;    ## no critic (TestingAndDebugging::ProhibitNoWarnings)
    my $sshd_settings  = run_quiet( 4, 'sshd', '-T' );
    my %sshd_conf      = map { split( /\s+/, $_ ) } $sshd_settings;
    if ( $sshd_conf{'permitrootlogin'} =~ m/^[Yy][Ee][Ss]/ ) {
        push @RECOMMENDATIONS,  "> PermitRootLogin is set to yes in /etc/ssh/sshd_config - consider setting to no or without-password instead!";
    }
    if ( $sshd_conf{'passwordauthentication'} =~ m/^[Yy][Ee][Ss]/ ) {
        push @RECOMMENDATIONS,  "> PasswordAuthentication is set to yes in /etc/ssh/sshd_config - consider using ssh keys instead!";
    }

    my $attr = isImmutable("/etc/ssh/sshd_config");
    push( @SUMMARY, "> The /etc/ssh/sshd_config file is " . MAGENTA "[IMMUTABLE]" ) unless( ! $attr );
    push @SUMMARY, expand( CYAN "\t\\_ indicates possible root-level compromise!" ) unless( ! $attr );
    return unless ( -e "/root/.ssh/authorized_keys" );
    my $authkeysGID    = ( stat("/root/.ssh/authorized_keys")->gid );
    open( my $fh, '<', '/root/.ssh/authorized_keys' );
    while( <$fh> ) {
        if ( $_ =~ m{mdrfckr} ) {
            push @SUMMARY, "> /root/.ssh/authorized_keys file contains a malicious key!";
            last;
        }
    }
    close($fh);
    my $authkeysGname = getgrgid($authkeysGID);
    if ( $authkeysGID > 0 ) {
        push @SUMMARY,
            "> The /root/.ssh/authorized_keys file has invalid group ["
          . MAGENTA $authkeysGname
          . YELLOW "] - "
          . CYAN "indicates possible root-level compromise";
    }
    my $attr = isImmutable('/root/.ssh/authorized_keys');
    push @SUMMARY, "> The /root/.ssh/authorized_keys file set to " . MAGENTA "[IMMUTABLE]" unless( ! $attr );
    push @SUMMARY, expand( CYAN "\t\\_ indicates possible root-level compromise!" ) unless( ! $attr );
}

sub misc_checks {
    my @dirs     = undef;
    my @files    = undef;
    my $fullpath = "";

    # coinminer
    @dirs  = qw( /root/non /root/non/non );
    @files = qw(
      run
      sh
      miner
      miner.pid
    );

    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            $fullpath = $dir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                push( @SUMMARY, "> Suspicious file found: possible bitcoin miner\n\t\\_ $fullpath");
                vtlink($fullpath);
                last;
            }
        }
    }

    @dirs  = qw( /dev/.udev /dev/.mdstat /dev/.mount );
    for my $dir (@dirs) {
        next if !-e $dir;
        push( @SUMMARY, "> Suspicious directory found: $dir [Possible rootkit]");
    }

    if ( -d '/proc/kallsyms' ) {
        my $sys_fs = run_quiet( 0, 'ls', '-la', '/sys/kernel/notes' );
        my @sys_fs = split /\n/, $sys_fs;
        my $kallsyms = run_quiet( 0, 'cat', '/proc/kallsyms' );
        my @kallsyms = split /\n/, $kallsyms;
        if (!@kallsyms) {
            push( @SUMMARY, "> Cannot read /proc/kallsyms (may be hidden by LKM rootkit)");
        }
        my $kallsyms_count = run_quiet( 0, 'cat', '/proc/kallsyms' );
        my @kallsyms_count = split /\n/, $kallsyms_count;
        $kallsyms_count = @kallsyms_count;
        chomp $kallsyms_count;
        if ($kallsyms_count < 100) {
            push( @SUMMARY, "> Suspiciously few symbols in /proc/kallsyms ($kallsyms_count) - possible LKM rootkit");
        }
    }

    my @modules = run_quiet( 0, 'lsmod' );
    my %bad_modules = (
        'hide_proc' => qr/hide_proc|hide_pid|cleaner|kbeast|kldd|suterusu|diamorphine/i,
        'rootkit'   => qr/knark|adore|enyelkm|allroot|modhide|tracker-fs/i,
    );
    shift @modules;
    for my $line (@modules) {
        chomp $line;
        my $mod = (split /\s+/, $line)[0] or next;
        for my $type (keys %bad_modules) {
            if ($mod =~ $bad_modules{$type}) {
                push( @SUMMARY, "> Suspicious kernel module loaded: $mod ($type)");
            }
        }
    }


    my $modules_ref = run_quiet( 0, 'cat', '/proc/modules' );
    my @modules_ref = split /\n/, $modules_ref;
    my $lsmod_ref = run_quiet( 0, 'lsmod' );
    my @lsmod_ref = split /\n/, $lsmod_ref;
    # lsmod includes a header line; /proc/modules does not
    splice( @lsmod_ref, 0, 1 );
    $modules_ref = @modules_ref;
    $lsmod_ref = @lsmod_ref;
    if ($modules_ref ne $lsmod_ref) {
        push( @SUMMARY, "> Mismatch between /proc/modules and lsmod - possible module hiding detected");
    }

    my $ww = run_quiet( 0, 'find', '/etc', '/bin', '/sbin', '/usr/bin', '/usr/sbin', '-type', 'f', '-perm', '-o+w' );
    my @ww = split /\n/, $ww;
    for my $f (@ww) {
        chomp $f;
        next if ( $f eq "/etc/unbound/.cagefs/var/run/cagefs/utmp" );       ## SOP-1022
        next unless $f;
        push( @SUMMARY, "> World-writeable system file [ $f ] found!");
    }


    if ( -d '/etc/systemd/system' ) {
        if (opendir my $dh, '/etc/systemd/system') {
            for my $entry (readdir $dh) {
                next if $entry eq '.' || $entry eq '..' || $entry !~ /\.service$/;
                my $path = "/etc/systemd/system/$entry";
                if (open my $fh, '<', $path) {
                    my $content = do { local $/; <$fh> };
                    close $fh;
                    if ($content =~ /ExecStart\s*=\s*(\S+)/) {
                        my $bin = $1;
                        if ($bin =~ /\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\.\/\w+/) {
                            push( @SUMMARY, "> Found service $entry runs from suspicious path: $bin");
                        }
                        if ($bin =~ /wget|curl|base64|python.*-c|perl.*-e/) {
                            push( @SUMMARY, "> Found service $entry ExecStart contains suspicious command: $bin");
                        }
                    }
                }
            }
            closedir $dh;
        }
    }

    # spy_master
    my $objdump = run_quiet( 2, 'objdump', '-T', '/usr/bin/ssh', '/usr/sbin/sshd' );
    my @objdump = split /\n/, $objdump;
    my $spymaster = grep ( { /spy_master/ } @objdump );
    if ($spymaster) {
        push @SUMMARY, "> Suspicious file found: evidence of spy_master running in ssh/sshd [ $spymaster ]";
    }

    # bitcoin
    @dirs =
      qw( /dev/shm/.X12-unix /dev/shm /usr/local/lib /dev/shm/.X0-locked /dev/shm/.X13-unix /tmp/.X19-unix/.rsync/a );
    @files =
      qw( a bash.pid cron.d dir.dir e f httpd kthreadd md.so screen.so y.so kdevtmpfs r systemd upd x aPOg5A3 de33f4f911f20761 e6mAfed prot);

    my $headerprinted = 0;
    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            $fullpath = $dir . "/" . $file;
            stat $fullpath;
            if ( -f _ or -d _ and not -z _ ) {
                if ( $headerprinted == 0 ) {
                    push( @SUMMARY,
                        "> Suspicous file found (possible bitcoin miner?)" );
                    $headerprinted = 1;
                }
                push( @SUMMARY, expand( CYAN "\t\\_ $fullpath" ) );
                vtlink($fullpath);
            }
        }
    }

    return unless my @crons_aref = get_cron_files();
    my @susp_cron_strings;
    my $susp_crons_ref = get_suspicious_cron_strings();
    push @susp_cron_strings, @$susp_crons_ref;
    my %suspicious_cron = (
        downloads    => qr/\b(wget|curl)\b.*\|\s*(bash|sh|perl|python)/i,
        execution    => qr/(?:base64|xxd)\s+.*-d/i,
        c2           => qr/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}.*(?:bash|sh|perl|curl|wget)/i,
        persistence  => qr/^\s*\@reboot\s+(?:bash|sh|perl|python)\s+\/tmp/i,
    );
    my @cronContains = undef;
    my $isImmutable  = "";
    my ( $roots_crontab_file ) = ( $distro ne "ubuntu" ) ? '/var/spool/cron/root' : '/var/spool/cron/crontabs/root';
    for my $cron (@crons_aref) {
        if ( $cron eq $roots_crontab_file ) {
            my $rootscron = run_quiet( 5, 'crontab', '-l' );
            my @rootscron = split( /\n/, $rootscron );
            my $croncnt   = @rootscron;
            if ( -e '/var/cpanel/dnslonly') {
                if ( $croncnt < 7 ) {
                    push @SUMMARY, "> Root's crontab contains less than 7 lines (not normal for cPanel DNSOnly servers), could indicate a root compromise";
                    next;
                }
            }
            if ( $croncnt < 15 ) {
                push @SUMMARY, "> Root's crontab contains less than 15 lines (not normal for cPanel servers), could indicate a root compromise";
            }
            if ( -z $cron ) {
                push @SUMMARY, "> Root's crontab is empty!\n\t\\_ Should never happen on a cPanel server and indicates a possible root compromise";
            }
        }
        $isImmutable = isImmutable($cron);
        my $attr = isImmutable($cron);
        if ($attr) {
            $isImmutable = MAGENTA "[IMMUTABLE]";
        }
        else {
            $isImmutable = "";
        }
        if ( open my $cron_fh, '<', $cron ) {
            while (<$cron_fh>) {
                chomp($_);
                next if $_ =~ /^#/ || $_ =~ /^\s*$/;
                for my $type (keys %suspicious_cron) {
                    if ($_ =~ $suspicious_cron{$type}) {
                        push @cronContains, expand( CYAN "\t \\_ " . $_ . "\n\t\t \\_ Contains: [ " . RED $type . CYAN " ] $isImmutable" ) unless( $_ =~ m{BitdefenderRedline} );
                    }
                }
                foreach my $susp_cron_string (@susp_cron_strings) {
                    chomp($susp_cron_string);
                    if ( $_ =~ m{\Q$susp_cron_string\E} ) {
                        push @cronContains,
                            expand( CYAN "\t \\_ "
                        . $cron
                        . "\n\t\t \\_ Contains: [ "
                        . RED $_
                        . CYAN " ] $isImmutable" ) unless( $cron =~ m{BitdefenderRedline} );
                    }
                }
            }
            close $cron_fh;
        }
    }
    splice( @cronContains, 0, 1 );
    if (@cronContains) {
        push( @SUMMARY, "> Possible malicious crons found:" );
        push( @SUMMARY, @cronContains );
    }

    @dirs = qw( /root/.ssh/.dsa/a /bin /etc/rc.local );
    @files =
      qw( f f.good in.txt nohup.out ftpsdns httpntp watchdog watchd0g.sh );
    for my $dir (@dirs) {
        next if !-d $dir;
        for my $file (@files) {
            $fullpath = $dir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                push( @SUMMARY,
                    "> Suspicious files found: possible bitcoin miner." );
                push( @SUMMARY, expand( CYAN "\t \\_ " . $fullpath . " exists" ) );
            }
        }
    }
    if ( -e "/bin/systemctl" ) {
        my $systemctl_status = run_quiet( 5, 'systemctl', 'status', 'rc-local.service' );
        my @systemctl_status = split /\n/, $systemctl_status;
        if ( grep ( { /mysql --noTest/ } @systemctl_status ) ) {
            push @SUMMARY, "> Found evidence of a bitcoin miner in /etc/rc.d/rc.local";
            push @SUMMARY, expand( "\t\\_ rc-local.service should not be running with mysql --noTest" );
        }
    }

    my $dhpcd_bin = run_quiet( 5, 'ls', '-al', '/bin/' );
    my @dhpcd_bin = split /\n/, $dhpcd_bin;
    foreach my $line(@dhpcd_bin) {
        chomp($line);
        push @SUMMARY, "> Found evidence of the dhpcd cryptominer in /bin directory" if ( $line =~ m/\A[a-z0-9]{26}\z/ );
        push @SUMMARY, expand( CYAN "\t\\_ $line" ) if ( $line =~ m/\A[a-z0-9]{26}\z/ );
    }

    open( my $fh, '<', '/etc/rc.local' ) || return;
    while ( <$fh> ) {
        chomp;
        push @SUMMARY, "> Found evidence of the dhpcd cryptominer in the /etc/rc.local file." if ( $_ =~ 'dhpcd' );
    }
    close( $fh );
}

sub file_report_id {
    my ($f) = @_;
    return '' unless defined $f && length $f;
    my $st = stat($f);
    return ( $st && ref($st) ) ? $st->dev . ':' . $st->ino : $f;
}

sub vtlink {
    my $FileToChk = shift;
    chomp($FileToChk);
    return if ( !-e "$FileToChk" );
    my $id = file_report_id($FileToChk);
    return if exists $CSI_REPORTED_FILES{$id};
    $CSI_REPORTED_FILES{$id} = 1;
    my $fStat = stat($FileToChk);
    if ( -f _ and not -z _ ) {
        my ($FileU)  = getpwuid( ( $fStat->uid ) );
        my ($FileG)  = getgrgid( ( $fStat->gid ) );
        $FileU = "UNKNOWN" if ( $FileU eq "" );
        $FileG = "UNKNOWN" if ( $FileG eq "" );
        my $FileSize = $fStat->size;
        my $ctime    = $fStat->ctime;
        my $sha256   = run_quiet( 4, 'sha256sum', $FileToChk );
        ($sha256only) = ( split( /\s+/, $sha256 ) )[0];
        my $ignoreHash = ignoreHashes($sha256only);
        my $knownHash  = known_sha256_hashes($sha256only);

        push @SUMMARY, expand( "> Suspicious file found: " . CYAN $FileToChk );

        # First let's check Virustotal.com
        my $ticketnum = $ENV{'TICKET'};
        $ticketnum = "DEBUG" if ($debug);
        chomp($ticketnum);
        my $ipaddr = run_quiet( 0, 'curl', '-s', '-4', "https://myip.cpanel.net/v1.0/" );
        chomp($ipaddr);
        if ( $sha256only && $ipaddr && $ticketnum && iam('cptech') || $debug ) {
            my $vtdata = run_quiet( 10, 'curl', '-s', '-4', "https://cpaneltech.ninja/cgi-bin/virustotal_check.pl?hash=$sha256only&ip=$ipaddr&ticket=$ticketnum" );
            my $output = decode_json($vtdata);
            my $URL    = $output->{data}->{links}->{self};
            $URL .= "/detection";
            $URL =~ s/api/gui/g;
            $URL =~ s/v3\///g;
            $URL =~ s/files/file/g;
            if ( !$ignoreHash ) {
                push @SUMMARY,
                  "> Checking hash at VirusTotal.com (3rd party)"
                  . expand( YELLOW "  [ Type: "
                      . CYAN $output->{data}->{attributes}->{type_description}
                      . YELLOW " ]"
                      . YELLOW "\n\t\\_ Size: "
                      . CYAN $FileSize
                      . YELLOW " Date Changed: "
                      . CYAN scalar localtime($ctime)
                      . YELLOW " Owned by U/G: "
                      . CYAN $FileU . "/"
                      . $FileG );
                if ( defined $output->{data}->{attributes}->{sha256} ) {
                    push @SUMMARY,
                      expand(
                            YELLOW "\t \\_ 256hash: "
                          . CYAN $output->{data}->{attributes}->{sha256}
                          . YELLOW "\n\t\\_ Classification: "
                          . CYAN $output->{data}->{attributes}->{popular_threat_classification}->{suggested_threat_label}
                          . YELLOW "\n\t\\_ "
                          . $output->{data}->{attributes}->{last_analysis_stats}->{malicious}
                          . CYAN
" anti-virus engines detected this as malicious at VirusTotal.com"
                          . YELLOW "\n\t\\_ First Seen: "
                          . CYAN scalar localtime(
                            $output->{data}->{attributes}->{first_submission_date}
                          )
                          . YELLOW
                          . " / Last Analyzed: "
                          . CYAN scalar localtime(
                            $output->{data}->{attributes}->{last_analysis_date}
                          )
                      );
                }
                else {
                    push @SUMMARY,
                      expand( YELLOW
                          "\t \\_ No matches found at VirusTotal.com" );
                }
            }
        }
        else {
            if ( !$ignoreHash ) {
                push @SUMMARY,
                  "> Checking hash at VirusTotal.com (3rd party)"
                  . expand( YELLOW "\n\t\\_ Size: "
                      . CYAN $FileSize
                      . YELLOW " Date Changed: "
                      . CYAN scalar localtime($ctime)
                      . YELLOW " Owned by U/G: "
                      . CYAN $FileU . "/"
                      . $FileG );
                push @SUMMARY, expand( RED "\t \\_ Unable to verify at virustotal.com. Please check manually by visiting:");
                push @SUMMARY, expand( GREEN "\t \\_ " . WHITE "https://www.virustotal.com/#/file/$sha256only/detection");
            }
        }
        if ($knownHash) {
            push @SUMMARY,
                MAGENTA "> The hash "
              . GREEN
              . $sha256only
              . MAGENTA " is known to be suspicious!";
        }
    }
}

sub rpm_yum_running_chk {
    my $continue = has_ps_command();
    return unless ($continue);
    for my $process (@process_list) {
        # CX-482
        next unless( $process =~ m{/usr/bin/rpm|/usr/bin/yum|apt upgrade|/usr/lib/apt/apt.systemd.daily update|lock_is_held update} );
        next if( $process =~ m{grep|wp-toolkit-cpanel} );
        logit("An rpm/yum or apt process may be running");
        print_warn( "An rpm/yum or apt process may be running (possible lock exists). Could cause some checks to hang waiting for process to complete.");
        exit;
    }
}

sub chk_shadow_hack {
    my $shadow_roottn_baks = run_quiet( 0, 'find', $HOMEDIR, '-name', 'shadow\.*', '-print' );
    if ($shadow_roottn_baks) {
        my @shadow_roottn_baks = split "\n", $shadow_roottn_baks;
        my $showHeader = 0;
        foreach $shadow_roottn_baks (@shadow_roottn_baks) {
            next unless( $shadow_roottn_baks =~ m{/etc/} );
            push @SUMMARY, "> Found the following directories containing the shadow.roottn.bak hack:" unless( $showHeader );
            push @SUMMARY, expand( MAGENTA "\t \\_ See: https://github.com/bksmile/WebApplication/blob/master/smtp_changer/wbf.php") unless( $showHeader );
            $showHeader=1;
            chomp($shadow_roottn_baks);
            push @SUMMARY, expand( CYAN "\t\t\\_ " . $shadow_roottn_baks );
        }
    }
    # CX-395 new roottn check
    my $chk_shadow_for_roottn = run_quiet( 0, 'find', $HOMEDIR, '-name', 'shadow' );
    my @chk_shadow_for_roottn = split /\n/, $chk_shadow_for_roottn;
    my $found_roottn = "";
    my $showHeader=0;
    foreach my $file( @chk_shadow_for_roottn ) {
        $found_roottn = run_quiet( 0, 'egrep', '\$roottn\$', $file );
        if ( $found_roottn ) {
            push @SUMMARY, "> Found evidence of shadow.roottn hack in $file" unless( $showHeader );
            push @SUMMARY, expand( MAGENTA "\t \\_ See: https://github.com/bksmile/WebApplication/blob/master/smtp_changer/wbf.php") unless( $showHeader );
            $showHeader=1;
            push @SUMMARY, expand( CYAN "\t\t\\_ " . $file . YELLOW " [ Check with " . BLUE "egrep '\\\$roottn\\\$' " . $file . YELLOW " ]" ) if ( $found_roottn );
            $found_roottn = "";
        }
    }
}

sub check_for_exim_vuln {
    my @exim_logs = (
        [ 'grep', '-E', '\${run', '/var/log/exim_mainlog' ],
        [ 'zgrep', '-E', '\${run', '/var/log/exim_mainlog.1.gz' ],
        [ 'zgrep', '-E', '\${run', '/var/log/exim_mainlog.2.gz' ],
        [ 'zgrep', '-E', '\${run', '/var/log/exim_mainlog.3.gz' ],
        [ 'zgrep', '-E', '\${run', '/var/log/exim_mainlog.4.gz' ],
    );
    my @chk_eximlog;
    for my $log (@exim_logs) {
        my ($cmd, @args) = @$log;
        my $logfile = $args[-1];
        next unless -e $logfile;
        my $result = run_quiet( 0, $cmd, @args );
        push @chk_eximlog, split /\n/, $result if $result;
    }
    if (@chk_eximlog) {
        push @SUMMARY, "> Found the following string in /var/log/exim_mainlog file. Possible root-level compromise was attempted:";
        for my $line (@chk_eximlog) {
            push @SUMMARY, expand( CYAN "\t\\_$line" );
        }
    }
}

sub spamscriptchk {
    #  Check for obfuscated Perl spamming script - will be owned by user check ps for that user and /tmp/dd
    opendir my $dh, "/tmp";
    my @tmpdirfiles = readdir($dh);
    closedir $dh;
    my $totaltmpfiles = @tmpdirfiles;
    return if $totaltmpfiles > 1000;
    my $showHeader = 0;
    my $susp_string_found = 0;
    foreach my $file_in_tmp (@tmpdirfiles) {
        chomp($file_in_tmp);
        next if ( $file_in_tmp eq "." || $file_in_tmp eq ".." );
        my $isASCII = run_quiet( 0, 'file', "/tmp/$file_in_tmp" );
        next unless( grep { /ASCII/ } $isASCII);
        if ( open( my $fh, '<', "/tmp/$file_in_tmp" ) ) {
            while ( <$fh> ) {
                next unless( $_ =~ m/295c445c5f495f5f4548533c3c3c3d29/);
                $susp_string_found = 1;
            }
            close( $fh );
        }
        if ($susp_string_found) {
            push @SUMMARY, "> Found evidence of user spamming script in /tmp directory" unless ($showHeader);
            $showHeader = 1;
            my $FileU = run_quiet( 4, 'stat', '-c', "%U", "/tmp/$file_in_tmp" );
            chomp($FileU);
            my $ExistsinTmp = " [ Exists and is owned by: " . CYAN $FileU . YELLOW " ]";
            push @SUMMARY, expand( "\t\\_ /tmp/" . $file_in_tmp . " " . $ExistsinTmp . "\n" );
        }
    }
}

sub check_for_ita_perl_hack {
    my $dir='/usr/local/share/. /ita';
    my $file='/usr/local/share/. /ita.gz';
    return unless( -d $dir );
    push @SUMMARY, MAGENTA "> POSSIBLE ROOT-LEVEL COMPROMISE! " . YELLOW "Suspicious directory found: " . WHITE $dir;
    push @SUMMARY, YELLOW "\t\\_ This directory has been known to send spam/phishing emails out and is in a root owned location.";
    if ( -e $file ) {
        push @SUMMARY, MAGENTA "> Suspicious file found: " . CYAN $file;
        push @SUMMARY, YELLOW "\t\\_ This file has been known to be malicious and is in a root owned location.";
    }
}

sub user_crons {
    my $crondir = ( $distro eq "ubuntu" ) ? "/var/spool/cron/crontabs" : "/var/spool/cron";
    opendir my $dh, $crondir;
    my @allcrons = readdir($dh);
    closedir $dh;
    my $usercron;
    my @crondata;
    my $cronline;
    my @susp_cron_strings;
    my $susp_crons_ref = get_suspicious_cron_strings();
    push @susp_cron_strings, @$susp_crons_ref;
    foreach $usercron (@allcrons) {
        next if ( $usercron eq '.' || $usercron eq '..' );
        next if ( $usercron eq 'root' );
        # Use a three-arg open with a lexical filehandle so that a crontab
        # file with an unusual name (e.g. one starting/ending with '|')
        # cannot be misinterpreted as a pipe-open and executed.
        my $usercron_fh;
        unless ( open( $usercron_fh, '<', "$crondir/$usercron" ) ) {
            next;
        }
        @crondata = <$usercron_fh>;
        close($usercron_fh);
        foreach $cronline (@crondata) {
            chomp($cronline);
            if ( $cronline =~ m{ perl \s (?:/var)?/tmp/[a-zA-Z]+ }xms ) {
                push @SUMMARY,
                    expand( CYAN "> Found suspicious cron entry in the "
                  . MAGENTA $usercron
                  . CYAN " user account:"
                  . YELLOW "\n\t\\_ $cronline" );
            }
            foreach my $susp_cron_string (@susp_cron_strings) {
                chomp($susp_cron_string);
                if ( $cronline =~ m{\Q$susp_cron_string\E} ) {
                    push @SUMMARY,
                        expand( CYAN "> Found suspicious cron entry in the "
                    . MAGENTA $usercron
                    . CYAN " user account:"
                    . YELLOW "\n\t\\_ $cronline" );
                }
            }
        }
    }
}

sub check_for_Super_privs {
    return if !-e "/var/lib/mysql/mysql.sock";
    my $MYSQL_BIN=find_mysql_bin();
    my $MySQLSuperPriv = run_quiet( 5, $MYSQL_BIN, '-BNe', "SELECT Host,User FROM mysql.user WHERE Super_priv='Y'" );
    my @MySQLSuperPriv = split /\n/, $MySQLSuperPriv;
    my $showHeader=0;
    foreach $MySQLSuperPriv(@MySQLSuperPriv) {
        next if( $MySQLSuperPriv =~ m{root|mysql.session|mysql} );
        push @SUMMARY, "> The following MySQL users have the Super Privilege:" unless($showHeader);
        $showHeader=1;
        my ( $MySQLHost, $MySQLUser ) = ( split( /\s+/, $MySQLSuperPriv ) );
        push @SUMMARY, expand( CYAN "\t \\_ User: " . MAGENTA $MySQLUser . CYAN " on Host: " . MAGENTA $MySQLHost );
    }
}

sub check_for_mysqlbackups_user {
    return if !-e "/var/lib/mysql/mysql.sock";
    my $MYSQL_BIN=find_mysql_bin();
    my $mysqlbackups_user = run_quiet( 5, $MYSQL_BIN, '-BNe', "SELECT User FROM mysql.user WHERE User LIKE 'mysqlbackups%'" );
    if ($mysqlbackups_user) {
        push @SUMMARY, CYAN
"> Found mysqlbackups user in MySQL.user table - Could be a MySQL backdoor";
    }
}

sub build_libkeyutils_file_list {
    my @dirs = qw( /lib /lib/tls /lib64 /lib64/tls /usr/lib /usr/lib/tls /usr/lib64 /usr/lib64/tls );
    my @libkeyutils_files;
    my %seen;
    for my $dir (@dirs) {
        next unless -e $dir;
        next if -l $dir;
        opendir( my $dir_fh, $dir ) or next;
        while ( my $file = readdir($dir_fh) ) {
            if ( $file =~ /^libkeyutils\.so\.(?:[\.\d]+)?$/ ) {
                my $path = "$dir/$file";
                my $id   = file_report_id($path);
                next if $seen{$id}++;
                push @libkeyutils_files, $path;
            }
        }
        closedir $dir_fh;
    }
    return \@libkeyutils_files;
}

sub get_cron_files {
    my @allcrons = glob( q{ /etc/cron.d/{.,}* /etc/cron.hourly/{.,}* /etc/cron.daily/{.,}* /etc/cron.weekly/{.,}* /etc/cron.monthly/{.,}* /etc/crontab /var/spool/cron/root /var/spool/cron/crontabs/root });
    my @cronlist;
    foreach my $cron( @allcrons ) {
        next if( grep { /\.{1,2}$/ } $cron );
        push @cronlist, $cron;
    }
    return @cronlist;
}

sub check_for_cpanel_bulk_injector_hard {
    my $showHeader=0;
    open( my $fh, '<', $ACCESS_LOG ) or return;
    while (<$fh>) {
        chomp;
        if ( $_ =~ m{cpanel-bulk-injector-hard} ) {
            push @SUMMARY, YELLOW "> Found cpanel_bulk_njector_hard Useragent in $ACCESS_LOG" unless( $showHeader );;
            $showHeader=1;
            push @SUMMARY, CYAN "\t\\_ $_";
        }
    }
    close($fh);
}

sub get_last_logins_WHM {
    my $lcUser = shift;
    my $dt     = DateTime->now;
    my $year   = $dt->year;
    open( my $accesslog_fh, '<', $ACCESS_LOG ) or return;
    my @ACCESSLOG = <$accesslog_fh>;
    close($accesslog_fh);
    my $accessline;
    my @Success;

    foreach $accessline (@ACCESSLOG) {
        chomp($accessline);
        my ( $ipaddr, $user, $date, $haslogin, $status ) =
          ( split( /\s+/, $accessline ) )[ 0, 2, 3, 6, 8 ];
        if (    $user eq "$lcUser"
            and $status eq "200"
            and $haslogin =~ m/post_login/
            and $date     =~ m/$year/ )
        {
            push( @Success, "$ipaddr" );
        }
    }
    my @unique_ips = uniq @Success;
    my $num;
    my $success;
    my $times;
    my $headerPrinted = 0;
    foreach $success (@unique_ips) {
        if ( $headerPrinted == 0 ) {
            push( @INFO,
"> The following IP address(es) logged on via WHM successfully as "
                  . CYAN $lcUser );
            $headerPrinted = 1;
        }
        chomp($success);
        $num   = grep { $_ eq $success } @Success;
        $times = "time";
        my $dispDate = "";
        if ( $num > 1 ) { $times = "times"; }
        push( @INFO, expand( CYAN "\t\\_ $success ($num $times)" ) ) unless ( $success =~ m/208\.74\.123\.|184\.94\.197\./ );
    }
}

sub get_last_logins_SSH {
    my $lcUser = shift;
    if ( !-e "/var/log/wtmp" ) {
        push @SUMMARY,
"> /var/log/wtmp is missing - last command won't work - could not check for root SSH logins";
        return;
    }
    my $dt   = DateTime->now;
    my $mon  = $dt->month_abbr;
    my $year = $dt->year;

    my $LastSSHRootLogins = run_quiet( 4, 'last', '-F', 'root' );
    my @LastSSHRootLogins = split /\n/, $LastSSHRootLogins;
    my $SSHLogins         = "";
    my @SSHIPs            = undef;
    foreach $SSHLogins (@LastSSHRootLogins) {
        my ( $lastIP, $cDay, $cMonth, $cDate, $cTime, $cYear ) = ( split( /\s+/, $SSHLogins ) )[ 2, 3, 4, 5, 6, 7 ];
        next unless( $lastIP );
        if ( $lastIP =~ m{:} ) {
            $lastIP .= "::";
            push @SSHIPs, $lastIP if( Cpanel::Validate::IP::is_valid_ipv6( $lastIP ));
            next;
        }
        push @SSHIPs, $lastIP unless ( ! Cpanel::Validate::IP::v4::is_valid_ipv4( $lastIP ) );
    }
    splice( @SSHIPs, 0, 1 );
    my @sortedIPs     = uniq @SSHIPs;
    my $headerPrinted = 0;
    foreach $SSHLogins (@sortedIPs) {
        if ( $headerPrinted == 0 ) {
            push( @INFO, "> The following IP address(es) logged on via SSH successfully as " . CYAN $lcUser . YELLOW " [ last -F root ]");
            $headerPrinted = 1;
        }
        push( @INFO, expand( CYAN "\t\\_ IP: $SSHLogins" ) ) unless ( $SSHLogins =~ m/208.74.12|184.94.197.|104.30.179.199|104.30.174.141/ );
    }
}

sub check_secure_log {
    my $lcUser = shift;
    logit( "Checking for IP addresses that logged on successfully as $lcUser" ) if ( $userscan );
    my $max_output = 3;
    my $hasJctl = ( -x '/usr/bin/journalctl' ) ? 1 : 0;
    my $secure_log_file = ( $distro eq 'ubuntu' ) ? '/var/log/auth.log' : '/var/log/secure';
    if ( -f $secure_log_file ) {
        my $output_line=0;
        my $showHeader=0;
        open( my $fh, '<', $secure_log_file );
        while( <$fh> ) {
            chomp($_);
            next unless( $_ =~ m/Accepted publickey|Accepted password|session opened for/ );
            if ( $_ =~ m/\Q$lcUser\E/ ) {
                next if( $_ =~ m/208\.74\.123|184\.94\.197/ );
                push( @INFO, "> The following entries for $lcUser were found in $secure_log_file:" ) unless( $showHeader );
                $showHeader=1;
                push @INFO, expand( CYAN "\t\\_ $_") unless( $output_line > $max_output );
                $output_line++;
            }
        }
        close( $fh );
    }
    if ( $hasJctl ) {
        my $showHeader=0;
        my $output_line=0;
        my $jctl_info = run_quiet( 0, 'journalctl', '-u', 'sshd', '--no-pager' );
        my @jctl_info = split /\n/, $jctl_info;
        foreach my $line(@jctl_info) {
            chomp($line);
            next unless( $line =~ m/Accepted publickey|Accepted password/ );
            if ( $line =~ m/for \Q$lcUser\E from/ ) {
                next if( $line =~ m/208\.74\.123|184\.94\.197/ );
                push( @INFO, "> The following entries were found via a journalctl call:" ) unless( $showHeader );
                $showHeader=1;
                push @INFO, expand( CYAN "\t\\_ $line" ) unless( $output_line > $max_output );
                $output_line++;
            }
        }
    }
}

sub get_whm_terminal_logins {
    my $lcUser = shift;
    open( my $accesslog_fh, '<', "/usr/local/cpanel/logs/access_log" ) or return;
    my @ACCESSLOG = <$accesslog_fh>;
    close($accesslog_fh);
    my $dt     = DateTime->now;
    my $year   = $dt->year;
    my $accessline;
    my @Success;

    foreach $accessline (@ACCESSLOG) {
        chomp($accessline);
        my ( $ipaddr, $user, $date, $haslogin, $status ) = ( split( /\s+/, $accessline ) )[ 0, 2, 3, 6, 8 ];
        if ( $user eq "$lcUser" and $status eq "200" and $haslogin =~ m{scripts12/terminal} and $date =~ m/$year/ ) {
            push( @Success, "$ipaddr" );
        }
    }
    my @unique_ips = uniq @Success;
    my $num;
    my $success;
    my $times;
    my $headerPrinted = 0;
    foreach $success (@unique_ips) {
        if ( $headerPrinted == 0 ) {
            push( @INFO, "> The following IP address(es) logged on via the WHM terminal (SSH) successfully as " . CYAN $lcUser );
            $headerPrinted = 1;
        }
        chomp($success);
        $num   = grep { $_ eq $success } @Success;
        $times = "time";
        my $dispDate = "";
        if ( $num > 1 ) { $times = "times"; }
        push( @INFO, expand( CYAN "\t\\_ $success ($num $times)" ) ) unless ( $success =~ m/208\.74\.123\.|184\.94\.197\./ );
    }
}

sub get_session_logins {
    my $lcUser = shift;
    open( my $sesslog_fh, '<', "/usr/local/cpanel/logs/session_log" ) or return;
    my @SESSLOG = <$sesslog_fh>;
    close($sesslog_fh);
    my $dt     = DateTime->now;
    my $year   = $dt->year;
    my $sessline;
    my @Success;

    foreach $sessline (@SESSLOG) {
        chomp($sessline);
        my ( $date, $app, $ipaddr, $user ) = ( split( /\s+/, $sessline ) )[ 0, 4, 5, 7 ];
        if ( substr( $user,0,length($lcUser) ) eq $lcUser and $app eq "[whostmgrd]" and $sessline =~ m{possessed=0} and $date =~ m/$year/ ) {
            push( @Success, "$ipaddr" );
        }
    }
    my @unique_ips = uniq @Success;
    my $num;
    my $success;
    my $times;
    my $headerPrinted = 0;
    foreach $success (@unique_ips) {
        if ( $headerPrinted == 0 ) {
            chop($lcUser);
            push( @INFO, "> The following IP address(es) successfully logged on via a session as " . CYAN $lcUser );
            $headerPrinted = 1;
        }
        chomp($success);
        $num   = grep { $_ eq $success } @Success;
        $times = "time";
        my $dispDate = "";
        if ( $num > 1 ) { $times = "times"; }
        push( @INFO, expand( CYAN "\t\\_ $success ($num $times)" ) ) unless ( $success =~ m/208\.74\.123\.|184\.94\.197\./ );
    }
}

sub get_user_pass_changes {
    my $lcUser = shift;
    open( my $accesslog_fh, '<', "/usr/local/cpanel/logs/access_log" ) or return;
    my @ACCESSLOG = <$accesslog_fh>;
    close($accesslog_fh);
    my $dt     = DateTime->now;
    my $year   = $dt->year;
    my $accessline;
    my @Success;

    foreach $accessline (@ACCESSLOG) {
        chomp($accessline);
        my ( $ipaddr, $user, $date, $chpass, $status ) =
          ( split( /\s+/, $accessline ) )[ 0, 2, 3, 6, 8 ];
        if (    $user eq "$lcUser"
            and $status eq "200"
            and $chpass =~ m/chrootpass|changepass.html/
            and $date   =~ m/$year/ )
        {
            push( @Success, "$ipaddr" );
        }
    }
    my @unique_ips = uniq @Success;
    my $num;
    my $success;
    my $times;
    my $headerPrinted = 0;
    foreach $success (@unique_ips) {
        if ( $headerPrinted == 0 ) {
            push( @INFO, "> The following IP address(es) changed the $lcUser password via the cPanel UI (in $year):") if ( $userscan );
            push( @INFO, "> The following IP address(es) changed the $lcUser password via the WHM UI (in $year):") unless( $userscan );
            $headerPrinted = 1;
        }
        chomp($success);
        my $dispDate = "";
        $num   = grep { $_ eq $success } @Success;
        $times = "time";
        if ( $num > 1 ) { $times = "times"; }
        push( @INFO, expand( CYAN "\t\\_ $success ($num $times)" ) ) unless ( $success =~ m/208\.74\.123\.|184\.94\.197\./ );
    }
}

sub check_api_tokens_log {
    return unless ( -e "/usr/local/cpanel/logs/api_tokens_log" );
    open( my $fh, "<", "/usr/local/cpanel/logs/api_tokens_log" );
    my $cnt = 0;
    my @api_tokens;
    while (<$fh>) {
        next unless ( $_ =~ m{json-api/passwd} );
        push @api_tokens, $_;
        $cnt++;
        last if $cnt > 10;
    }
    if ( $cnt >= 10 ) {
        my ($first_line) = ( split( /\s+/, @api_tokens[0] ) )[0];
        my ($last_line)  = ( split( /\s+/, @api_tokens[-1] ) )[0];
        if ( $first_line eq $last_line ) {
            push @SUMMARY,
"> Excessive (10 or more) password changes via root owned API token found in api_tokens_log file.\n\t\\_ Should be reviewed by an administrator or security consultant.";
        }
    }
}

sub check_if_file_is_binary {
    my @dirs = qw( /root/sshd /root /tmp );
    my @files = qw( .bash_logout apt.log );
    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            my $fullpath = $dir . "/" . $file;
            my $isELF = check_file_for_elf( $fullpath );
            push @SUMMARY, "> Found $fullpath to be an ELF binary, known to be malware!" if( $isELF );
        }
    }
}

sub check_file_for_elf {
    my $tcFile  = shift;
    $tcFile =~ s/'//g;
    chomp($tcFile);
    my $ELFfile = run_quiet( 0, 'file', "$tcFile" );
    return 1 if ( $ELFfile =~ m/ ELF / );
    return 0;
}

sub get_conf {
    my $conf = shift;
    my %cpconf;
    if ( open( my $cpconf_fh, '<', $conf ) ) {
        local $/ = undef;
        %cpconf = map { ( split( /=/, $_, 2 ) )[ 0, 1 ] }
          split( /\n/, readline($cpconf_fh) );
        close $cpconf_fh;
        return %cpconf;
    }
    else {
        print_warn("Could not open file: $conf\n");
    }
    return;
}

sub check_for_ransomware_all {
    my $found_ransom = 0;
    my $max_detected = 5;
    my @patterns = (
        [ '*.lilocked', 'Evidence of lilocked ransomware' ],
        [ '*.filenew',  'Evidence of filenew ransomware' ],
        [ '*.sorry',    'Evidence of sorry ransomware' ],
        [ '*.monti',    'Evidence of MONTI ransomware' ],
    );
    for my $pat_info (@patterns) {
        my ($ext, $msg) = @$pat_info;
        my $result = run_quiet( 0, 'find', '/', '-xdev', '-maxdepth', '3', '-name', $ext, '-print' );
        next unless $result;
        my @files = split /\n/, $result;
        next unless @files;
        my $cnt = 0;
        push @SUMMARY, "> $msg detected. Listing the first " . CYAN $max_detected;
        for my $file (@files) {
            chomp($file);
            push @SUMMARY, expand( CYAN "\t\\_ $file" ) unless $cnt >= $max_detected;
            $cnt++;
        }
        $found_ransom = 1;
    }
    if ( -e '/root/How-To-Restore-Your-Files.txt' ) {
        push @SUMMARY, "> Evidence of filenew ransomware detected.";
        push @SUMMARY, expand( CYAN "\t\\_ How-To-Restore-Your-Files.txt ransom note found in /root." );
    }
}

sub check_sudoers_file {
    my @sudoersfiles = glob(q{/etc/sudoers.d/*});
    push @sudoersfiles, "/etc/sudoers" unless ( !-e "/etc/sudoers" );
    my $showHeader          = 0;
    my $external_ip_address = run_quiet( 0, 'curl', '-s', '-4', "https://myip.cpanel.net/v1.0/" );
    chomp($external_ip_address);
    my $isAWS_IP = getAWS_IPs($external_ip_address);
    foreach my $sudoerfile (@sudoersfiles) {
        chomp($sudoerfile);
        next if ( $sudoerfile =~ m{/etc/sudoers.d/ticket[0-9]} );
        open( my $fh, '<', $sudoerfile ) or next;
        my @sudoers = <$fh>;
        close($fh);
        foreach my $sudoerline (@sudoers) {
            chomp($sudoerline);
            next
              if ( $sudoerline =~ m/^(#|$|root|Defaults|%wheel|%sudo|%admin)/ );
            next if ( $sudoerline =~ m/ec2-user/ && $isAWS_IP );
            next
              if ( $sudoerline =~
                m/cloudlinux|centos|ubuntu|wp-toolkit|cloud-user|rocky/ );
            next unless ( $sudoerline =~ m/ALL$/ );
            push @SUMMARY,
              "> Found non-root users with insecure privileges in a sudoer file."
              unless ( $showHeader == 1 );
            $showHeader = 1;
            if ( $sudoerline =~ m/ALL, !root/ ) {
                push @SUMMARY,
expand( "\t\\_ $sudoerfile: $sudoerline has !root - might be susceptible to CVE-2019-14287" );
            }
            else {
                push @SUMMARY, expand( CYAN "\t\\_ $sudoerfile: " . MAGENTA $sudoerline );
            }
        }
    }
}

sub getAWS_IPs {
    my $chkIP = shift;
    chomp($chkIP);
    use NetAddr::IP;
    my $AWSsubnets = run_quiet( 0, 'curl', '-s', '-4',
        'https://ip-ranges.amazonaws.com/ip-ranges.json' );
    my @AWSsubnets = split /\n/, $AWSsubnets;
    foreach my $awsline (@AWSsubnets) {
        chomp($awsline);
        next unless ( $awsline =~ m/ip_prefix/ );
        my ($aws_ip_range) = ( split( /\s+/, $awsline ) )[2];
        $aws_ip_range =~ s/\"//g;
        $aws_ip_range =~ s/,//g;
        my $network = NetAddr::IP->new($aws_ip_range);
        my $ip      = NetAddr::IP->new($chkIP);
        if ( $ip->within($network) ) {
            return 1;
        }
        else {
            return 0;
        }
    }
}

sub FileExists {
    my $param = shift;
    foreach my $file2 (@{$param}) {
        if ( -e "$file2" || -l "$file2" ) {
            return 1;
        }
    }
    return 0;
}

sub _suspicious_rule_regex {
    my ($rule) = @_;
    return if ( !defined $rule || !length $rule );

    my $pattern = $rule;
    my $forced  = $pattern =~ s{\Are:\s*}{} ? 1 : 0;

    return if (   !$forced
               && $pattern !~ m/\{[0-9]+(?:,[0-9]*)?\}/
               && $pattern !~ m/\][+?]/ );

    my $re = eval { qr{\A(?:$pattern)\z} };
    return if !$re;
    return ( $re, _suspicious_rule_root($pattern), $pattern );
}

sub _suspicious_rule_root {
    my ($pattern) = @_;
    my $prefix = $pattern;
    $prefix =~ s{[ \[\]{}()*+?|\\^$~:=<>,;'"].*}{}s;
    my $atdir = ( $prefix =~ s{/+\z}{} ) ? 1 : 0;
    return '.' if ( !length $prefix && !$atdir );
    return '/' if ( !length $prefix );
    return $prefix if $atdir;
    return dirname($prefix);
}

sub _suspicious_regex_scan {
    my ( $root, $rules, $maxdepth, $maxmatches ) = @_;
    my @found;
    my @queue = ( [ $root, 0 ] );
    while ( my $item = shift @queue ) {
        my ( $dir, $depth ) = @{$item};
        my $dh;
        if ( !opendir( $dh, $dir ) ) {
            next;
        }
        while ( my $entry = readdir($dh) ) {
            next if ( $entry eq '.' || $entry eq '..' );
            my $path = $dir . '/' . $entry;
            $path =~ s{\A\./}{} if ( $dir eq '.' );
            lstat($path) or next;
            if ( -d _ ) {
                push @queue, [ $dir . '/' . $entry, $depth + 1 ]
                  if ( $depth < $maxdepth );
            }
            for my $rule ( @{$rules} ) {
                next if ( $rule->{found} >= $maxmatches );
                next if ( $path !~ $rule->{re} );
                $rule->{found}++;
                push @found, [ $rule, $path ];
                last;
            }
        }
        closedir($dh);
    }
    return @found;
}

sub look_for_suspicious_files {
    my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/suspicious_files.txt');
    my $ua      = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res     = $ua->get($url);
    my $content = $res->decoded_content;
    return if ( !$res->is_success || !defined $content || !length $content );
    my @files = split /\n/, $content;
    my %regexrules;
    for my $file (@files) {
        chomp($file);
        $file =~ s/'//g;
        $file =~ s/\A"//;
        $file =~ s/"\z//;
        next if ( $file !~ m{\S} );
        my ($re, $root, $pattern) = _suspicious_rule_regex($file);
        if ($re) {
            $regexrules{$root} ||= [];
            push @{ $regexrules{$root} }, { re => $re, pattern => $pattern, found => 0 };
        }
        my @arr;
        if ( $file =~ m{\s} ) {
            push @arr, $file if ( -e $file || -l $file );
        }
        else {
            @arr = glob( $file );
        }
        my @unreported;
        for my $candidate (@arr) {
            next if exists $CSI_REPORTED_FILES{ file_report_id($candidate) };
            push @unreported, $candidate;
        }
        @arr = @unreported;
        my $result = FileExists(\@arr);
        next unless( $result );
        my $dirname=dirname($file);
        if ( $dirname ) {
            push @SUMMARY, "> A suspicious file was found within " . WHITE $dirname;
            push @SUMMARY, CYAN "\t\\_ Run: " . MAGENTA "file $file" . CYAN " to get the full name.";
            $CSI_REPORTED_FILES{ file_report_id($_) } = 1 for @arr;
            next;
        }
        my $fStat  = lstat($file);
        my $fileType = "file"      unless ( -d $file );
        $fileType = "directory" unless ( -f $file );
        my ($FileU)  = getpwuid( ( $fStat->uid ) );
        my ($FileG)  = getgrgid( ( $fStat->gid ) );
        my $FileSize = $fStat->size;
        my $ctime    = $fStat->ctime;
        my $isNOTowned;
        if ( $distro eq "ubuntu" ) {
            open( my $save_stderr_fh, '>&STDERR' );
            open( STDERR, '>', '/dev/null' ) if ( ! $debug );
            $isNOTowned = run_quiet( 5, 'dpkg', '-S', $file );
            open( STDERR, '>&=' . fileno($save_stderr_fh) ) if ( ! $debug );
        }
        else {
            $isNOTowned = run_quiet( 5, 'rpm', '-qf', $file );
        }
        chomp($isNOTowned);
        my $RPMowned = ( $isNOTowned eq "no path found matching pattern" || $isNOTowned eq "" || $isNOTowned =~ m/not owned by/ ) ? "No" : "Yes";
        my $isImmutable = ( isImmutable($file) ) ? MAGENTA " [IMMUTALBE]" : "";
        my $isELF = check_file_for_elf($file);
        my $ignoreHash = ignoreHashes($sha256only);
        if ($isELF) {
            my $contains_bash = run_quiet( 0, 'hexdump', '-C', "$file" );
            if ( $contains_bash =~ m/bin.*bash|<\?php/ ) {
                push @SUMMARY, expand( "> $file contains shell/php code within the header - Found via hexdump -C $file | egrep 'bin.*bash|<\?php'");
            }
            my $sha256 = run_quiet( 0, 'sha256sum', "$file" );
            chomp($sha256);
            ($sha256only) = ( split( /\s+/, $sha256 ) )[0];
            my $ignoreHash = ignoreHashes($sha256only);
            vtlink($file) unless ($ignoreHash);
        }
        else {
            push @SUMMARY,
            expand( "> Suspicious $fileType found: "
                  . CYAN $file
                  . $isImmutable
                  . expand( YELLOW "\n\t\\_ Size: "
                  . CYAN $FileSize
                  . YELLOW " Date Changed: "
                  . CYAN scalar localtime($ctime)
                  . YELLOW " PKG Is Owned: "
                  . CYAN $RPMowned
                  . YELLOW " Owned by U/G: "
                  . CYAN $FileU . "/"
                  . $FileG ) );
        }
    }

    my $maxmatches    = 20;
    my $headerprinted = 0;
    for my $root ( sort keys %regexrules ) {
        next if ( !-d $root );
        my $maxdepth = ( $root eq '/' ) ? 3 : 6;
        for my $hit ( _suspicious_regex_scan( $root, $regexrules{$root}, $maxdepth, $maxmatches ) ) {
            my ( $rule, $path ) = @{$hit};
            my $id = file_report_id($path);
            next if ( exists $CSI_REPORTED_FILES{$id} );
            $CSI_REPORTED_FILES{$id} = 1;
            if ( !$headerprinted ) {
                push @SUMMARY, "> A suspicious file matching a pattern was found within " . WHITE $root;
                $headerprinted = 1;
            }
            push @SUMMARY, CYAN "\t\\_ " . MAGENTA $path . CYAN " matched " . MAGENTA $rule->{pattern};
        }
    }
}

sub check_proc_sys_vm {
    my $sysctl = { map { split( /\s=\s/, $_, 2 ) } split( /\n/, timed_run( 0, 'sysctl', '-a' ) ) };
    if ( defined( $sysctl->{'vm.nr_hugepages'} )
        && $sysctl->{'vm.nr_hugepages'} > 0 )
    {
        push( @SUMMARY,
                "> Found suspicious value for vm.nr_hugepages ["
              . CYAN $sysctl->{'vm.nr_hugepages'}
              . YELLOW "] - Possible cryptominer?" );
    }
    if ( defined( $sysctl->{'net.ipv4.tcp_timestamps'} )
        && $sysctl->{'net.ipv4.tcp_timestamps'} == 0 )
    {
        push( @SUMMARY,
"> Found net.ipv4.tcp_timestamps is disabled - Possible BrickerBot DDoS #malware?"
        );
    }
}

sub _ignore {
    my $rule2ignore = shift;
    my $file2ignore = shift;
    if ( $rule2ignore =~ m{} ) {
        return 0;
    }
    if ( $file2ignore =~ m{/usr/local/cpanel/logs/access_log|/root/.bash_history} ) {
        return 0;
    }
    return 1;
}

sub smtpfoxhacks {
    return if( -d $File::Find::name );
    my $hassmtpF0x = run_quiet( 0, 'grep', '-E', 'anonymousfox-|smtpf0x-|anonymousfox|smtpf', "$File::Find::name" );
    if ( $hassmtpF0x ) {
        push @SUMMARY, "> Found suspicious smtpF0x/AnonymousF0x vulnerability in " . CYAN $File::Find::name;
    }
}

sub known_sha256_hashes {
    my $checksum = shift;
    return 0 unless defined $checksum && length $checksum;
    return 1 if ( grep { /\Q$checksum\E/ } @knownhashes );
    return 0;
}

sub check_apitokens_json {
    my $dir='/var/cpanel/authn/api_tokens_v2/whostmgr';
    return unless( -d $dir );
    opendir my $dh, $dir;
    my @files = readdir($dh);
    closedir $dh;
    foreach my $file (@files ) {
        next if ( $file eq '.' or $file eq '..' );
        my $attr = isImmutable( "$dir/$file" );
        if ($attr) {
            push @SUMMARY,
                "> Found the " . CYAN "$dir/$file" . YELLOW " file set to " . MAGENTA "IMMUTABLE";
            push @SUMMARY, expand( "\t\\_ This is highly unusual and could indicate a root compromise!");
        }
    }
}

sub get_api_tokens {
    my $list_tokensJSON = get_whmapi1( 'api_token_list' );
    my $showHeader=0;
    for my $token_hr ( values %{ $list_tokensJSON->{data}->{tokens} // {} } ) {
        my $expires_at = ( $token_hr->{'expires_at'} ) ? scalar(localtime( $token_hr->{'expires_at'} )) : "Never";
        push @INFO, "> The following API Tokens are present (hopefully you are aware of them)?" unless( $showHeader );
        $showHeader=1;
        push @INFO, expand( CYAN "\t\\_ Token Name: " . GREEN $token_hr->{'name'} . CYAN "  Created: " . GREEN scalar(localtime($token_hr->{'create_time'})) . CYAN "  Expires: " . GREEN $expires_at );
        push @INFO, expand( BLUE "\t\t\\_ACLS:\t" . YELLOW , join(", ", map { "" . $_ } grep { $token_hr->{'acls'}->{$_} } keys %{ $token_hr->{'acls'} // {} }) );
        my $x=join("", map { " " . $_ } grep { $token_hr->{'acls'}->{$_} } keys %{ $token_hr->{'acls'} // {} }), "\n";
        if ( $x =~ m{ all } ) {
            push @INFO, expand( RED "\tDANGER! - The " . GREEN $token_hr->{name} . RED " API Token has the ALL ACL enabled!" );
        }
    }
}

sub check_for_junglesec {
    if ( has_command('iptables') ) {
        my $iptables_rules = run_quiet( 0, 'iptables', '-L', '-n' );
        my @iptables_rules = split /\n/, $iptables_rules;
        foreach my $IPRule(@iptables_rules) {
            next unless( $IPRule =~ m{dport 64321} );
            if ( $IPRule =~ m{j ACCEPT} ) {
                push( @SUMMARY, "> Port 64321 set to ACCEPT in firewall - evidence of backdoor created by JungleSec Ransomware");
            }
            last;
        }
    }
    my $SearchJungleSec = run_quiet( 0, 'find', '/', '-xdev', '-maxdepth', '3', '-name', '*junglesec*', '-print' );
    if ($SearchJungleSec) {
        push( @SUMMARY, "> Found possible JungleSec Ransomware - found several encrypted files with the junglesec extension.");
        push( @SUMMARY, expand( CYAN "\t\\_ Run: " . MAGENTA "find / -xdev -maxdepth 3 -name '*junglesec*'" ) );
    }
}

sub check_for_chaos {
    my $uname_output = run_quiet( 4, 'uname', '-a' );
    return unless( $uname_output =~ m/获取失败/ );
    push( @SUMMARY, "> Found possible evidence of Chaos Rootkit" );
    push( @SUMMARY, expand( "\t\\_ uname -a command returned 获取失败 which translates to GET failed and is evidence of this rootkit" ));
}

sub check_for_pack2theroot {
    my $check_for_packagekit = run_quiet( 0, 'journalctl', '--no-pager', '-u', 'packagekt' );
    my @check_for_packagekit = split /\n/, $check_for_packagekit;
    my $showHeader=0;
    foreach my $line( @check_for_packagekit ) {
        if ( $line =~ m/emitted_finished/i ) {
            push( @SUMMARY, "> Found possible evidence of Pack2TheRoot [CVE-2026-41651]" ) unless( $showHeader );
            $showHeader=1;
            push( @SUMMARY, expand( "\t\\_ $line" ));
        }
    }
}

sub check_for_panchan {
    my $persist=0;
    my $binary=0;
    my $listening_port=0;

    my $check_persist = run_quiet( 0, 'systemctl', 'list-units', '--full', '-all' );
    my @check_persist = split( /\n/, $check_persist );
    if ( grep { /systemd-worker.service/ } @check_persist ) {
        $persist=1;
    }

    my $xinetd_files = run_quiet( 0, 'find', '/', '-maxdepth', '1', '-name', 'xinetd', '-type', 'f' );
    my @xinetd_files = split /\n/, $xinetd_files;
    if ( grep { /xinetd/ } @xinetd_files ) {
        $binary=1;
    }
    if ( has_command('netstat') ) {
        my $check_port = run_quiet( 0, 'netstat', '-lno' );
        my @check_port = split /\n/, $check_port;
        if ( grep { /1919/ } @check_port ) {
            $listening_port=1;
        }
    }
    if ( $persist && $binary && $listening_port ) {
        push @SUMMARY, "> Found evidence of possible panchan botnet";
        push @SUMMARY, expand( YELLOW "\t\\_ Tests performed:" );
        push @SUMMARY, expand( CYAN "\t\t\\_ systemctl list-units --full -all | grep 'systemd-worker.service'" );
        push @SUMMARY, expand( CYAN "\t\t\\_ find / -maxdepth 1 -name xinetd -type f | grep 'xinetd'" );
        push @SUMMARY, expand( CYAN "\t\t\\_ netstat -lno | grep -wq 1919" );
    }
}

sub isImmutable {
    my $FileToCheck = shift;
    return if !-e $FileToCheck;
    return if -l $FileToCheck;
    my $attr = run_quiet( 3, '/usr/bin/lsattr', $FileToCheck );
    return 1 if ( $attr =~ m/^\s*\S*[ai]/ );
    return 0;
}

sub chk_md5_htaccess {
    if (! $cpconf{'use_apache_md5_for_htaccess'} ) {
        push @RECOMMENDATIONS, "> Use MD5 passwords with Apache is disabled in Tweak Settings.";
        push @RECOMMENDATIONS, expand( CYAN "\t\\_ Uses Crypt-encoded passwords instead of MD5-encoded passwords.");
        push @RECOMMENDATIONS, expand( CYAN "\t\\_ This limits a maximum of 8 characters which isn't very secure.");
    }
}

sub get_cpupdate_conf {
    my $conf = '/etc/cpupdate.conf';
    my %conf;
    if ( open( my $conf_fh, '<', $conf ) ) {
        local $/ = undef;
        %conf = map { ( split( /=/, $_, 2 ) )[ 0, 1 ] }
          split( /\n/, readline($conf_fh) );
        close $conf_fh;
    }
    return \%conf;
}

sub check_cpupdate_conf {
    return unless my $cpupdate_conf = get_cpupdate_conf();
    my $showHeader = 0;
    if ( $cpupdate_conf->{'UPDATES'} eq "never" ) {
        push @RECOMMENDATIONS, "> Checking the /etc/cpupdate.conf file..."
          unless ($showHeader);
        push @RECOMMENDATIONS,
          expand( CYAN "\t\\_ Automatic cPanel Updates are disabled" );
        $showHeader = 1;
    }
    if ( $cpupdate_conf->{'UPDATES'} eq "manual" ) {
        push @RECOMMENDATIONS, "> Checking the /etc/cpupdate.conf file..."
          unless ($showHeader);
        push @RECOMMENDATIONS,
          expand( CYAN "\t\\_ Automatic cPanel Updates are set to manual" );
        $showHeader = 1;
    }
    if ( $cpupdate_conf->{'RPMUP'} eq "never" ) {
        push @RECOMMENDATIONS, "> Checking the /etc/cpupdate.conf file..."
          unless ($showHeader);
        push @RECOMMENDATIONS, expand( CYAN "\t\\_ Automatic RPM Updates are disabled" );
        $showHeader = 1;
    }
    if ( $cpupdate_conf->{'RPMUP'} eq "manual" ) {
        push @RECOMMENDATIONS, "> Checking the /etc/cpupdate.conf file..."
          unless ($showHeader);
        push @RECOMMENDATIONS,
          CYAN expand( "\t\\_ Automatic RPM Updates are set to manual" );
        $showHeader = 1;
    }
    if ( $cpupdate_conf->{'SARULESUP'} eq "never" ) {
        push @RECOMMENDATIONS, "> Checking the /etc/cpupdate.conf file..."
          unless ($showHeader);
        push @RECOMMENDATIONS,
          expand( CYAN
"\t\\_ Automatic SARULESUP Updates are disabled - SpamAssassin rules might be outdated" );
        $showHeader = 1;
    }
    if ( $cpupdate_conf->{'SARULESUP'} eq "manual" ) {
        push @RECOMMENDATIONS, "> Checking the /etc/cpupdate.conf file..."
          unless ($showHeader);
        push @RECOMMENDATIONS,
          expand( CYAN
"\t\\_ Automatic SARULESUP Updates are set to manual - SpamAssassin rules might be outdated" );
        $showHeader = 1;
    }
}

sub check_apache_modules {
    return if ( !-d "/etc/apache2/modules" );
    my $ApacheMod;
    opendir( my $apachemods_fh, "/etc/apache2/modules" );
    my @ApacheMods = sort( readdir($apachemods_fh) );
    closedir($apachemods_fh);
    my @OnlyApacheMods;
    my $FoundOne=0;
    my @FoundMod;
    my @OnlyApacheMods;
    if ( $distro eq 'ubuntu' ) {
        my $allApacheMods = run_quiet( 5, 'dpkg', '-L', 'ea-apache24' );
        my @allApacheMods = split /\n/, $allApacheMods;
        foreach my $ApacheMod( @allApacheMods ) {
            next unless( $ApacheMod =~ m{modules/mod_} );
            $ApacheMod =~ s{/usr/lib64/apache2/modules/}//g;
            push @OnlyApacheMods, $ApacheMod;
        }
        my $allApacheMods = run_quiet( 5, 'dpkg', '-l', "ea-apache24*" );
        my @allApacheMods = split /\n/, $allApacheMods;
        foreach my $ApacheMod( @allApacheMods ) {
            next unless( $ApacheMod =~ m{mod-} );
            $ApacheMod = ( split( /\s+/, $ApacheMod ) )[1];
            $ApacheMod =~ s{ea-apache24-}{}g;
            $ApacheMod =~ s{-}{_}g;
            $ApacheMod .= ".so";
            push @OnlyApacheMods, $ApacheMod;
        }
        foreach my $line( @ApacheMods ) {
            next if( $line eq "." || $line eq ".." );
            # quick patch to address CPANEL-40756
            if ( $line eq 'mod_evasive24.so' ) {
                $line = 'mod_evasive.so';
            }
            if ( ! grep { m/\Q$line\E/ } @OnlyApacheMods ) {
                $FoundOne++;
                push @FoundMod, $line . " ";
            }
        }
    }
    else {          ## RPM based
        foreach my $line( @ApacheMods ) {
            next if( $line eq "." || $line eq ".." );
            my $rpmInfo = run_quiet( 2, 'rpm', '-qf', "/etc/apache2/modules/$line" );
            if ( $rpmInfo =~ m{not owned} ) {
                $FoundOne++;
                push @FoundMod, $line . " ";
            }
        }
    }

    if ($FoundOne > 0) {
        push( @SUMMARY, expand( "> Found an Apache module in /etc/apache2/modules that is not owned by any package.\n\t\\_ " . CYAN "Should be investigated " . MAGENTA @FoundMod));
    }
}

sub check_changepasswd_modules {
    my $dir = '/usr/local/cpanel/Cpanel/ChangePasswd/';
    return unless ( -d $dir );
    return unless opendir( my $dh, $dir );
    my @dir_contents = readdir $dh;
    close $dh;
    return unless @dir_contents;
    my @suspicious;
    foreach my $module (@dir_contents) {
        next if ( $module eq '.' or $module eq '..' );
        next if ( $module eq 'DigestAuth.pm' );
        next if ( $module eq 'SampleModule.pmtxt' );
        push @suspicious, $module if ( -s $dir . $module );
    }
    if (@suspicious) {
        push @SUMMARY,
            "> Found custom module(s) in "
          . GREEN "/usr/local/cpanel/Cpanel/ChangePasswd/"
          . YELLOW " directory";
        my $suspline;
        foreach $suspline (@suspicious) {
            push @SUMMARY, expand( CYAN "\t\\_ " . $suspline );
        }
        push @SUMMARY, "\nThese files should be investigated!";
    }
}

sub ignoreHashes {
    my $HashToIgnore  = shift;
    return 0 unless defined $HashToIgnore && length $HashToIgnore;
    my @hashes2ignore = qw(
      c9dd336748b4fc2ab4bac2cb5a4690e13e03eb64d51cd000584e6da253145d11
      0290562d8299414dfb276d534000d122dbc1c514f49ca7ca0757ddd519880636
    );
    if ( grep { /\Q$HashToIgnore\E/ } @hashes2ignore ) {
        return 1;
    }
    else {
        return 0;
    }
}

sub check_for_unprotected_backdoors {
    my $UNP_backdoors = run_quiet( 0, 'find', '-L', '/usr/local/cpanel/base/unprotected/', '-name', '*.php', '-print' );
    if ($UNP_backdoors) {
        my @UNP_backdoors = split "\n", $UNP_backdoors;
        push @SUMMARY, "> Found suspicious PHP files (possible backdoor) in /usr/local/cpanel/base/unprotected";
        foreach $UNP_backdoors (@UNP_backdoors) {
            chomp($UNP_backdoors);
            vtlink($UNP_backdoors);
        }
    }
}

sub check_resellers_for_all_ACL {
    open( my $resellers_fh, '<', "/var/cpanel/resellers" ) or return;
    my @RESELLERS = <$resellers_fh>;
    close($resellers_fh);
    my $reseller;
    my $rACL;
    my @rACLs;
    foreach $reseller (@RESELLERS) {
        chomp($reseller);
        my ( $lcReseller, $lcACLs ) = ( split( /:/, $reseller ) );
        chomp($lcReseller);
        chomp($lcACLs);
        next if ( substr( $lcReseller, 0, 5 ) eq "cptkt" );
        my @rACLs = split /,/, $lcACLs;
        foreach $rACL (@rACLs) {
            chomp($rACL);
            next unless ( $rACL eq "all" );
            push @INFO,
                "> The reseller "
              . CYAN $lcReseller
              . " has the "
              . RED "ALL"
              . YELLOW " ACL which has root privileges";
            get_last_logins_WHM($lcReseller);
            get_session_logins($lcReseller . ':');
            get_whm_terminal_logins($lcReseller);
            get_last_logins_SSH($lcReseller);
            check_secure_log($lcReseller);
            get_user_pass_changes($lcReseller);
            next;
        }
    }
}

sub check_for_ransomwareEXX {
    my $rwEXX = glob(q{/root/!NEWS_FOR_*.txt});
    if ($rwEXX) {
        push( @SUMMARY, "> Found evidence of the EXX ransomware!" );
        push( @SUMMARY, expand("\t\\_ $rwEXX") );
    }
}

sub has_command {
    my $cmd = shift;
    return 1 if Cpanel::FindBin::findbin($cmd);
    return 0;
}

sub has_ps_command {
    my $whichPS = Cpanel::FindBin::findbin('ps');
    return 1 if ($whichPS);
    push @SUMMARY,
        '> '
      . CYAN
      . 'ps command is missing (checked for /usr/bin/ps and /bin/ps)'
      . YELLOW ' - Could indicate a possible root-level compromise';
    return 0;
}

sub check_for_yara {
    return 1 if ( -e "/usr/local/bin/yara" );
    my $yara_headers =
      run_quiet( 30, 'curl', '-sL', '-4', '--head', 'https://github.com/VirusTotal/yara/releases/latest' );
    my @yara_headers = split /\n/, $yara_headers;
    my $yara_version;
    foreach my $line (@yara_headers) {
        chomp($line);
        next unless ( $line =~ m/Location:/i );
        my ($yara_url) = ( split( /\s+/, $line ) )[1];
        $yara_version = ( split( /\//, $yara_url ) )[-1];
        last;
    }
    if ( !$yara_version ) {
        logit("Couldn't obtain lastest Yara version");
        return 0;
    }
    chomp($yara_version);
    logit("Downloading latest Yara tarball");
    chdir("$csidir");
    my $download_yara = run_quiet( 30, 'wget', '-q',
        "https://github.com/VirusTotal/yara/archive/$yara_version.tar.gz" );
    if ( -e "$csidir/$yara_version.tar.gz" ) {
        logit("Extracting Yara tarball");
        my $extract_tarball =
          run_quiet( 20, 'tar', 'xzf',
            "$csidir/$yara_version.tar.gz" );
        $yara_version =~ s/v//g;
        if ( -d "$csidir/yara-$yara_version" ) {
            chdir("$csidir/yara-$yara_version");
            logit("Installing Yara");
            my $install_yara =
              run_quiet( 60,
                "./bootstrap.sh 2>&1 > /dev/null" )
              unless ($debug);
            my $install_yara =
              run_quiet( 60, "./bootstrap.sh" )
              unless ( !$debug );
            my $install_yara =
              run_quiet( 60,
                "./configure 2>&1 > /dev/null" )
              unless ($debug);
            my $install_yara =
              run_quiet( 60, "./configure" )
              unless ( !$debug );
            my $install_yara =
              run_quiet( 60,
                "make 2>&1 > /dev/null" )
              unless ($debug);
            my $install_yara =
              run_quiet( 60, "make" )
              unless ( !$debug );
            my $install_yara =
              run_quiet( 60,
                "make install 2>&1 > /dev/null" )
              unless ($debug);
            my $install_yara =
              run_quiet( 60, "make install" )
              unless ( !$debug );
            my $install_yara =
              run_quiet( 60,
                "make check 2>&1 > /dev/null" )
              unless ($debug);
            my $install_yara =
              run_quiet( 60, "make check" )
              unless ( !$debug );

            if ( !-e "/etc/ld.so.conf.d/yaralib.conf" ) {
                if ( open( my $yaralib_fh, '>', '/etc/ld.so.conf.d/yaralib.conf' ) ) {
                    print $yaralib_fh "/usr/local/lib\n";
                    close($yaralib_fh);
                }
                run_quiet( 40, 'ldconfig' );
            }
            if ( -e "/usr/local/bin/yara" ) {
                logit("Yara install successful");
                return 1;
            }
            else {
                logit("Yara install failed");
                return 0;
            }
        }
        else {
            logit("Yara extraction failed");
            return 0;
        }
    }
    else {
        logit("Yara download failed");
        return 0;
    }
}

sub check_for_suspicious_user {
    my $url      = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/suspicious_users.txt');
    my $ua      = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res     = $ua->get($url);
    my $suspusers = $res->decoded_content;
    my @suspusers   = split /\n/, $suspusers;
    foreach my $user(@suspusers) {
        chomp($user);
        my $id_found = run_quiet( 5, 'id', $user );
        chomp($id_found);
        if ( $id_found ) {
            push @SUMMARY, "> Found suspicious user " . CYAN $user . YELLOW " in /etc/passwd file.\n\t\\_ $id_found";
        }
    }
}

sub check_hosts_file {
    return unless ( -e "/etc/hosts" );
    if ( open( my $fh, '<', '/etc/hosts' ) ) {
        my $showHeader = 0;
        while (<$fh>) {
            if ( $_ =~
m/localhost blockchain.info|localhost 100.100.25.3 jsrv.aegis.aliyun.com|localhost 100.100.25.4 update.aegis.aliyun.co|localhost 185.164.72.119|localhost pinto.mamointernet.icu|localhost lsd.systemten.org|localhost ix.io|fuck you "sic"/
              )
            {
                push @SUMMARY,
"> Possible crypto malware on this server (suspicious entries found in /etc/hosts file"
                  unless ($showHeader);
                $showHeader = 1;
            }
        }
        close($fh);
    }
}

sub check_etc_files {
    my @susp_users = qw( gh0stx sclipicibosu mexalzsherifu Aut0m );
    return unless ( -e '/etc/group' ) ;    ## If this is true, you have more serious problems.
    my @dirs = qw( /etc /etc/sudoers.d );
    my @files = qw( group passwd sudoers );
    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            my $fullpath = $dir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                open( my $fh, '<', "$dir/$file" );
                while ( <$fh> ) {
                    foreach my $susp_user (@susp_users) {
                        chomp($susp_user);
                        if ( $_ =~ m{\Q$susp_user\E} ) {
                            push @SUMMARY, "> Found suspicious user in $dir/$file - " . CYAN $susp_user;
                        }
                    }
                }
                close( $fh );
            }
        }
    }
}

sub check_binaries_for_shell {
    my @binaries =
      qw( /bin/ping /usr/bin/crontab /usr/bin/newgrp /usr/bin/pkexec /bin/su /usr/bin/quota );
    foreach my $binary (@binaries) {
        my $isELF = check_file_for_elf($binary);
        next unless ($isELF);
        my $contains_bash =
          run_quiet( 0, 'hexdump', '-C', "$binary" );
        if ( $contains_bash =~ m/bin.*bash|<\?php/ ) {
            push @SUMMARY,
"> The $binary program contains hidden malware in header (hexdump -C $binary | egrep 'bin.*bash|<\?php')";
        }
    }
}

sub _init_run_state {
    return if defined $RUN_STATE;
    $RUN_STATE = {
        STATE => 0,
        type  => {
            cptech => 1 << 0,
        },
    };
    return 1;
}

sub _set_run_type {
    my ($type) = @_;
    print STDERR "Runtime type ${type} doesn't exist\n" and return
      unless exists $RUN_STATE->{type}->{$type};
    return $RUN_STATE->{STATE} |= $RUN_STATE->{type}->{$type};
}

sub iam {    ## no critic (RequireArgUnpacking)
    my $want = 0;
    grep {
        return 0 unless exists $RUN_STATE->{type}->{$_};
        $want |= $RUN_STATE->{type}->{$_}
    } @_;
    return $want == ( $want & $RUN_STATE->{STATE} );
}

sub get_json_from_command {
    my @cmd = @_;
    return Cpanel::JSON::Load(
        run_quiet( 30, @cmd ) );
}

sub get_whmapi1 {
    return get_json_from_command( 'whmapi1', '--output=json', @_ );
}

sub check_for_ncom_rootkit {
    return if !-e "/etc/ld.so.preload";
    return if -e "/lib/libgrubd.so";
    my @strings =
      qw( libncom libselinux drop_suidshell_if_env_is_set shall_stat_return_error is_readdir64_result_invisible is_readdir_result_invisible drop_dupshell is_file_invisible);
    if ( -e '/lib64/libncom.so.4.0.1' || -e '/lib64/libselinux.so.4' ) {
        my $load_preload = run_quiet( 0, 'strings',
            '/etc/ld.so.preload' );
        my @load_preload = split /\n/, $load_preload;
        foreach my $preload (@load_preload) {
            chomp($preload);
            if ( grep { $preload =~ /\Q$_\E/ } @strings ) {
                push( @SUMMARY,
expand( "\t\\_ /etc/ld.so.preload contains evidence of NCOM rootkit [ "
                      . CYAN $preload
                      . " ]" ) );
            }
        }
    }
}

sub check_env_for_susp_vars {
    my $env_output = run_quiet( 0, 'env' );
    return unless defined $env_output && length $env_output;
    my @env = split /\n/, $env_output;
    if ( grep { /HIDE_THIS_SHELL/ } @env ) {
        push @SUMMARY, "> Found HIDE_THIS_SHELL environment variable. Could indicate presence of the Azazel Rootkit";
    }
    if ( grep { /I_AM_HIDDEN/ } @env ) {
        push @SUMMARY, "> Found I_AM_HIDDEN environment variable. Could indicate presence of the Hiddenwasp Rootkit";
    }
    if ( grep { /HTTP_SETTHIS/ } @env ) {
        push @SUMMARY, "> Found HTTP_SETTHIS environment variable. Could indicate presence of the Symbiote Rootkit";
    }
    if ( grep { /AAZHDE/ } @env ) {
        push @SUMMARY, "> Found AAZHDE environment variable. Could indicate presence of the perfcc/perfctl coin miner";
    }
}

sub check_for_perfcc {
    my $maxdepth=5;
    my @suspfound;
    my @patterns = (
        [ 'd', '*/.local/bin' ],
        [ 'f', '*/.local/bin/ldd' ],
        [ 'f', '*/.local/bin/lsof' ],
        [ 'f', '*/.local/bin/top' ],
        [ 'f', '*/.local/bin/crontab' ],
    );
    foreach my $pattern (@patterns) {
        my ( $type, $path ) = @$pattern;
        my $result = run_quiet( 0, 'find', $HOMEDIR, '-maxdepth', $maxdepth, '-type', $type, '-iwholename', $path );
        push @suspfound, $result if ( defined $result && length $result );
    }
    return unless @suspfound > 1;
    push @SUMMARY, "> Found evidence of the Perf.cc/Perfctl malware: ";
    foreach my $suspfile(@suspfound) {
        chomp($suspfile);
        push @SUMMARY, expand( CYAN "\t\\_ $suspfile" );
    }
}

sub check_for_xbash {
    return if( ! -f '/etc/my.cnf' );
    my ( %mycnf_variables, $mycnf_key, $mycnf_value );
    open( my $fh, '<', '/etc/my.cnf' );
    while( <$fh> ) {
        next if( substr( $_, 0,1 ) eq "#" || substr( $_, 0,1 ) eq "[" );
        next if( $_ eq "" );
        ($mycnf_key, $mycnf_value ) = ( split( /=/, $_ ) );
        chomp($mycnf_value);
        next if ( $mycnf_key eq "" or $mycnf_value eq "" );
        $mycnf_variables{$mycnf_key} = $mycnf_value;
    }
    close($fh);
    my $mysql_datadir = ( defined $mycnf_variables{'datadir'} ) ? $mycnf_variables{'datadir'} : '/var/lib/mysql';
    return unless ( -d $mysql_datadir );

    opendir( my $dh, $mysql_datadir );
    my @mysql_databases = readdir($dh);
    closedir $dh;

    foreach my $database (@mysql_databases) {
        chomp $database;
        next unless ( $database =~ m/PLEASE_READ|README_TO_RECOVER|GODRANSOM/ );

        # The database directory name, and later each table name SHOW
        # TABLES returns, are both chosen by whoever owns the database -
        # on shared hosting, an unprivileged customer with no shell
        # access. Neither may ever be interpolated into SQL as raw text.
        # Require a strict identifier shape (letters, digits, underscore,
        # '$') before using a name at all, and additionally backtick-quote
        # it (doubling any embedded backtick) as a second layer, since a
        # bare identifier should never be trusted even after validation.
        my $safe_db = _safe_mysql_identifier($database);
        unless ($safe_db) {
            push( @SUMMARY, "> Possible Xbash variant ransomware detected. Found a suspicious database name that does not look like a valid MySQL identifier (skipping further checks on it for safety): " . CYAN $database );
            next;
        }

        push( @SUMMARY, "> Possible Xbash variant ransomware detected. Database's missing? Database " . CYAN $database . YELLOW " exists!" );

        # Rather than depending on a specific pid-file path (which varies
        # by OS and MySQL/MariaDB package, and per field testing may not
        # exist at all on some Ubuntu MariaDB installs), check the
        # already-collected process list for a live mysqld/mariadbd
        # process instead. That's what this check actually needs to know,
        # and it works the same way regardless of where - or whether - a
        # pid file is kept.
        next unless grep { /\b(?:mysqld|mariadbd)\b/ } @process_list;

        my $MYSQL_BIN = find_mysql_bin();
        my $tables_raw = run_quiet( 6, $MYSQL_BIN, '-BNe', "SHOW TABLES FROM $safe_db;" );
        next unless defined $tables_raw && length $tables_raw;

        # Handle each table name on its own line as a separate, validated
        # statement, instead of interpolating the whole (possibly
        # multi-line, attacker-controlled) SHOW TABLES output into one
        # SELECT - that single combined string is what let a crafted
        # table name smuggle a second, stacked SQL statement in before.
        foreach my $table ( split /\n/, $tables_raw ) {
            chomp $table;
            next unless length $table;
            my $safe_table = _safe_mysql_identifier($table);
            unless ($safe_table) {
                push( @SUMMARY, expand( CYAN "\t\\_ Skipped a table name that does not look like a valid MySQL identifier (possible SQL injection attempt): " . YELLOW $table ) );
                next;
            }
            # LIMIT caps how much a single call can pull back, in case a
            # legitimate-looking "ransom note" table is unexpectedly huge.
            my $RansomwareNote = run_quiet( 6, $MYSQL_BIN, '-BNe', "SELECT * FROM $safe_db.$safe_table LIMIT 5;" );
            next unless defined $RansomwareNote && length $RansomwareNote;
            chomp($RansomwareNote);
            push( @SUMMARY, expand( CYAN "\t\\_ Ransomeware Note: $RansomwareNote" ) );
        }
    }
}

sub _safe_mysql_identifier {
    # Validates a MySQL database/table name against a strict identifier
    # character class and returns it backtick-quoted (with any embedded
    # backtick doubled) for safe interpolation into a statement, or undef
    # if the name doesn't look like an ordinary identifier. Used anywhere
    # a database- or table-owner-controlled name needs to go into SQL.
    my $name = shift;
    return undef unless defined $name && length $name;
    return undef unless $name =~ /^[A-Za-z0-9_\$]+$/;
    ( my $escaped = $name ) =~ s/`/``/g;
    return "`$escaped`";
}

sub check_for_cronRAT {
    # check for evidence of cronRAT - https://sansec.io/research/cronrat
    my @dirs = qw( /dev/shm /tmp /var/tmp );
    my @files = qw( www-shared
        server-worker-shared
        sql-shared
        php-shared
        systemd-user.lock
        php.lock
        php-fpm.lock
        www-server.lock
        php_sess_RANDOM
        zend_cache___RANDOM
        php_cache
        www_cache
        worker_cahce
        logo_edited_DATE.png
        user_edited_DATE.css
        custom_edited_DATE.css
    );
    # Yes, the misspelling of worker_cahce is intentional :)
    my $fullpath;
    my $fullstat;
    my $showHeader=0;
    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            $fullpath = $dir . "/" . $file;
            ($fullstat) = Cpanel::SafeRun::Errors::saferunnoerror( 2, 'stat', $fullpath );
            next unless( $fullstat );
            my @fullstat = split /\n/, $fullstat;
            foreach my $line( @fullstat ) {
                next unless( $line =~ m{File:} );
                my ( $foundPath ) = ( split( /\s+/, $line ))[2];
                chomp($foundPath);
                push @SUMMARY, "> Suspicious files found: possible cronRAT exploit." unless( $showHeader );
                push @SUMMARY, expand( "\t\\_ See: https://sansec.io/research/cronrat" ) unless( $showHeader );
                $showHeader=1;
                push @SUMMARY, expand( CYAN "\t \\_ " . $fullpath . " exists" ) unless ( !$fullpath );
            }
        }
        for my $dir (@dirs) {
            next unless -d $dir;
            my @files;
            if (opendir my $dh, $dir) {
                @files = readdir $dh;
                closedir $dh;
            }
            for my $f (@files) {
                next if $f eq '.' || $f eq '..';
                my $path = "$dir/$f";
                if (-f $path && -x _ && $f =~ /^\./ && $f !~ /^\.font/) {
                    push @SUMMARY, "> Hidden executable in $dir";
                }
                if (-x $path && $f =~ /^(kworker|xenbus|kswapd|watchdog|crypt|httpd|nginx|mysqld|php|perl|python)$/) {
                    push @SUMMARY, "> Masquerading process binary in $dir: $f";
                }
            }
        }
    }

    for my $file( @files ) {
        chomp($file);
        my $found = run_quiet( 0, 'find', '/run/user', '-iname', $file, '-print' );
        if ( $found ) {
            push @SUMMARY, "> Suspicious files found: possible cronRAT exploit." unless( $showHeader );
            push @SUMMARY, expand( "\t\\_ See: https://sansec.io/research/cronrat" ) unless( $showHeader );
            chomp( $found );
            push @SUMMARY, expand( CYAN "\t \\_ " . $found . " exists" );
        }
    }
}

sub check_proc_environ {
    my @patterns = qw( LD_L1BRARY_PATH nuclear.x86 wtim);
    my @procs = glob( '/proc/*/environ' );
    my $found=0;
    my @found=undef;
    my $showHeader=0;
    foreach my $file(@procs) {
        chomp($file);
        for my $pattern (@patterns) {
            $found = run_quiet( 0, 'grep', '-a', $pattern, $file );
            push @SUMMARY, "> Suspicious string found in: " . WHITE $file . "\n\t\\_ " . CYAN $pattern if ( $found );
        }
    }
}

sub get_hashes {
    my $url      = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/known_256hashes.txt');
    my $ua      = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res     = $ua->get($url);
    return $res->decoded_content;
}

sub check_for_cve_vulnerabilities {
    my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/cve_data.json');
    my $ua;
    my $res;
    my $CVEDATA;
    my @CVEDATA;
    $ua  = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    $res = $ua->get($url);
    $CVEDATA  = $res->decoded_content;
    @CVEDATA  = split /\n/, $CVEDATA;
    open( my $fh, '>:encoding(UTF-8)', "$csidir/cve_data.json" );
    foreach my $line(@CVEDATA) {
        chomp($line);
        print $fh $line . "\n";
    }
    close( $fh );
    my $data;
    if ( open ( my $json_stream, "$csidir/cve_data.json" ) ) {
        local $/ = undef;
        my $json = JSON::PP->new;
        $data = $json->decode(<$json_stream>);
        close($json_stream);
    }
    my $showHeader=0;
    foreach my $line( @{ $data } ) {
        my $pkg = $line->{Package_Name};
        my $cve = $line->{CVE_ID};
        my $patchedver = $line->{Patched_Version};
        my $firstvuln = $line->{First_Vulnerable_Version};
        my $os_vuln = $line->{OS_Vulnerable};

        if ( is_os_vulnerable( $os_vuln ) ==0 ) {
            print CYAN "Skipping " . YELLOW $pkg . CYAN " checks because this OS is " . GREEN "NOT vulnerable\n" if ( $debug );
            next;
        }

        # Check if package is installed
        print CYAN "Checking if " . YELLOW $pkg . " is installed: " if ( $debug );
        my $installed = is_installed( $pkg );
        my $is_installed = ( $installed ) ? "Yes" : "No";
        print GREEN $is_installed . "\n" if ( $debug );
        next unless( $installed );

        # Check if package is kernel or linux-headers (if so, uname -r must be added)
        print CYAN "Checking if " . YELLOW $pkg . " is a kernel/linux-header package: " if ( $debug );
        my $pkg1 = is_kernel( $pkg );        ## Checks to see if $pkg is a kernel or linux-headers pacakge!
        my $is_kernel = ( $pkg1 =~ m{kernel|linux-header} ) ? "Yes" : "No";
        print GREEN $is_kernel . "\n" if ( $debug );
        $pkg=$pkg1;

        # If we get here, it is installed, now get the version number
        print CYAN "Getting version number of " . YELLOW $pkg . ": " if ( $debug );
        chomp( my $pkgver = get_pkg_version( $pkg ) );
        print GREEN "[$pkgver]\n" if ( $debug );

        # Safety net: version_compare() returns false (not "unknown") for
        # a string that doesn't look like a valid version, which means a
        # blank/unparseable $pkgver would otherwise fail OPEN below (every
        # "next if version_compare(...)" is skipped, so the package gets
        # reported as vulnerable regardless of what's actually installed).
        # If we can't reliably determine the installed version, log it and
        # skip this package rather than risk a false "vulnerable" report.
        if ( !defined($pkgver) || $pkgver eq '' || $pkgver !~ /^\d/ ) {
            logit("Could not determine a valid version for package '$pkg' (parsed value: '" . ( defined($pkgver) ? $pkgver : 'undef' ) . "') - skipping CVE check for this package");
            next;
        }

        # OpenSSL 1.x uses letter suffixes (1.1.1w) plus, for packages such as
        # ea-openssl11, a release number once the letters ran out (1.1.1w-10).
        # Convert both to a purely numeric version (1.1.1.23.10) so version_compare() works.
        my $legacy_ssl  = ( $pkg =~ m{openssl} && $pkgver =~ m{^1\.} ) ? 1 : 0;
        my $pkgrel      = ( $legacy_ssl && $distro ne 'ubuntu' ) ? get_pkg_release( $pkg ) : '';
        my $digitpkgver = '';
        if ( $legacy_ssl ) {
            $digitpkgver = digit_to_alpha( $pkgver, $pkgrel ) // '';
            # cve_data.json may hold either the letter form (1.1.1w / 1.1.1w-10) or the digit form (1.1.1.23 / 1.1.1.23.10)
            $patchedver = digit_to_alpha( $patchedver ) // $patchedver if ( defined $patchedver && $patchedver =~ /[a-z]/ );
            $firstvuln  = digit_to_alpha( $firstvuln )  // $firstvuln  if ( defined $firstvuln  && $firstvuln  =~ /[a-z]/ );
            print GREEN "$pkgver" . ( $pkgrel ne '' ? "-$pkgrel" : '' ) . " (Converted to: $digitpkgver)\n" if ( $debug );
        }

        # check changelog for the CVE
        my $found_in_changelog = found_in_changelog( $pkg, $cve );
        next unless( ! $found_in_changelog );

        # If not Ubuntu, check dnf updateinfo --quiet --list --all --cve
        if ( $distro ne 'ubuntu' ) {
            next if ( found_in_dnf_update( $cve ) );
        }

        # Kernel/linux-header packages only: last fallback is KernelCare (kcarectl --patch-info)
        if ( $gl_is_kernel == 1 && kernelcare_installed() ) {
            print BOLD GREEN "\n\t\\_ Not found via changelog/dnf, KernelCare detected - Checking with --patch-info\n" if ( $debug );
            next if ( found_in_kernelcare( $cve ) );
        }

        # check to see if version is greater than the patchedver variable
        # (compare only as many components as the data entry specifies)
        my $op1='>';
        chomp($patchedver);
        my $cmp_patched = $legacy_ssl ? trim_to_depth( $digitpkgver, $patchedver ) : $pkgver;
        my $vercmp = ( version_compare( $cmp_patched, $op1, $patchedver ) ) ? "Yes - Patched" : "No";
        next if ( $vercmp =~ m/^Yes/ );

        # check to see if version is greater than the firstvuln variable
        my $op2='>';
        chomp($firstvuln);
        my $cmp_first = $legacy_ssl ? trim_to_depth( $digitpkgver, $firstvuln ) : $pkgver;
        $vercmp = ( version_compare( $cmp_first, $op2, $firstvuln ) ) ? "Yes - Patched" : "No";
        next if ( $vercmp =~ m/^Yes/ );

        push @SUMMARY, "> The following packages might be vulnerable to known CVE's" unless( $showHeader );
        $showHeader=1;
        push @SUMMARY, expand( CYAN "\t\\_ $pkg is Vulnerable to $cve" );
        push @SUMMARY, expand( GREEN "\t\\_ The following check was used to verify this");
        if ( $distro eq 'ubuntu' ) {
            if ( $found_in_changelog ) {
                if ( -f "/usr/share/doc/$pkg/changelog.Debian.gz" ) {
                    push @SUMMARY, expand( YELLOW "\t\\_ zgrep -E '" . $cve . "' /usr/share/doc/" .  $pkg . "/changelog.Debian.gz");
                }
                if ( -f "/usr/share/doc/$pkg/CHANGES.gz" ) {
                    push @SUMMARY, expand( YELLOW "\t\\_ zgrep -E '" . $cve . "' /usr/share/doc/" .  $pkg . "/CHANGES.gz");
                }
            }
            else {
                push @SUMMARY, expand( YELLOW "\t\\_ " . $cmp_patched . WHITE " is " . MAGENTA $op1 . " " . YELLOW $patchedver . ": " . $vercmp);
            }
        }
        else {
            if ( $found_in_changelog ) {
                push @SUMMARY, expand( YELLOW "\t\\_ rpm -q " . $pkg . " --changelog | grep -E '" . $cve ."'");
                push @SUMMARY, expand( CYAN "\t\\_ This check does NOT take corrupt RPM dbs into account, and CAN report false-positive results if corrupt.");
            }
            else {
                push @SUMMARY, expand( YELLOW "\t\\_ " . $cmp_patched . WHITE " is " . MAGENTA $op1 . " " . YELLOW $patchedver . ": " . $vercmp);
            }
        }
        push @SUMMARY, expand( BOLD BLUE "\t-----" );
    }
}

sub is_os_vulnerable {
    my $tcOSData = shift;
    my @tcOSData = split /\s+/, $tcOSData;
    my $os_vulnerable=0;
    if ( $tcOSData eq 'ALL' ) {
        return 1;
    }
    foreach my $tcOSLine(@tcOSData) {
        chomp($tcOSLine);
        my ( $tcOSDist,$tcOSVer ) = (split( /\-/, $tcOSLine ));
        chomp( $tcOSDist);
        chomp( $tcOSVer);
        my $op='>=';
        if ( $distro eq $tcOSDist ) {
            if ( version_compare( $distro_version, $op, $tcOSVer) ) {
                $os_vulnerable=1;
                last;
            }
        }
    }
    return $os_vulnerable;
}

# Convert an OpenSSL 1.x letter version (plus optional release) into a numeric one.
#   "1.1.1w"    => "1.1.1.23"
#   "1.1.1za"   => "1.1.1.27"       (z=26, then za=27, zb=28 ...)
#   "1.1.1w-10" => "1.1.1.23.10"
#   "1.1.1"     => "1.1.1.0"
# An explicit release may be passed as the second argument (it wins over one embedded in the string).
sub digit_to_alpha {
    my ( $tcPkgVer, $tcRelease ) = @_;
    return unless defined $tcPkgVer;
    return unless $tcPkgVer =~ /^(\d+)\.(\d+)\.(\d+)(?:([a-z])([a-z]?))?(?:-(\d+))?/;
    my ( $maj, $min, $patch, $l1, $l2, $rel ) = ( $1, $2, $3, $4, $5, $6 );
    $tcRelease = $rel unless ( defined $tcRelease && $tcRelease ne '' );

    my $sub = 0;
    $sub += ord( lc $l1 ) - 96 if ( defined $l1 && $l1 ne '' );
    $sub += ord( lc $l2 ) - 96 if ( defined $l2 && $l2 ne '' );

    my @parts = ( $maj, $min, $patch, $sub );
    push @parts, $tcRelease if ( defined $tcRelease && $tcRelease ne '' );
    return join( '.', @parts );
}

# 1 => a ... 26 => z, 27 => za ... 52 => zz
sub num_to_alpha {
    my $n = shift;
    return ''                        if ( !$n || $n < 1 );
    return chr( 96 + $n )            if ( $n <= 26 );
    return 'z' . chr( 96 + $n - 26 ) if ( $n <= 52 );
    return 'zz';    # out of range, clamp
}

# "1.1.1.23" => "1.1.1w", "1.1.1.27.10" => "1.1.1za-10"
sub alpha_to_digit {
    my $tcPkgVer = shift;
    return $tcPkgVer unless defined $tcPkgVer;
    my ( $maj, $min, $patch, $sub, $rel ) = split( /\./, $tcPkgVer );
    return $tcPkgVer unless ( defined $patch );
    my $ret = join( '.', $maj, $min, $patch ) . num_to_alpha( $sub );
    $ret .= "-$rel" if ( defined $rel && $rel ne '' );
    return $ret;
}

# Release number of an installed rpm (e.g. "10.cp1186" => 10)
sub get_pkg_release {
    my $tcPkg = shift;
    my $rel = run_quiet( 0, 'rpm', '-q', '--queryformat', '%{Release}', $tcPkg );
    return ( defined $rel && $rel =~ /^(\d+)/ ) ? $1 : '';
}

# Cut $ver down to the same number of components as $ref, so a data entry of
# "1.1.1.23" matches every release of 1.1.1w, while "1.1.1.23.10" is release-aware.
sub trim_to_depth {
    my ( $ver, $ref ) = @_;
    return $ver unless ( defined $ver && defined $ref );
    my @r = split /[\._]/, $ref;
    my $depth = scalar( @r );
    my @v = split /[\._]/, $ver;
    splice( @v, $depth ) if ( @v > $depth );
    return join( '.', @v );
}

sub is_kernel {
    my $tcPkg = shift;
    $gl_is_kernel=0;
    if ( $tcPkg =~ m{kernel|linux-headers} ) {
        my $uname = run_quiet( 0, 'uname', '-r' );
        chomp($uname);
        if ( $distro eq 'ubuntu' ) {
            $tcPkg="linux-headers-$uname";
        }
        else {
            $tcPkg="kernel-$uname";
        }
        $gl_is_kernel=1;
    }
    return $tcPkg;
}

sub found_in_changelog {
    my $tcPkg = shift;
    my $tcCVE = shift;
    my $in_chglog=0;
    my $in_chglog1=0;
    my $in_chglog2=0;
    if ($distro eq 'ubuntu' ) {
        if ( -f "/usr/share/doc/$tcPkg/changelog.Debian.gz" ) {
            $in_chglog1 = ( run_quiet( 0, 'zgrep', '-E', "$tcCVE", "/usr/share/doc/$tcPkg/changelog.Debian.gz" ) ) ? 1 : 0;
        }
        if ( -f "/usr/share/doc/$tcPkg/CHANGES.gz" ) {
            $in_chglog2 = ( run_quiet( 0, 'zgrep', '-E', "$tcCVE", "/usr/share/doc/$tcPkg/CHANGES.gz" ) ) ? 1 : 0 unless( $in_chglog1 );
        }
        $in_chglog=1 unless( $in_chglog1 == 0 && $in_chglog2 == 0 );
    }
    else {
        $in_chglog1 = run_quiet( 0, 'rpm', '-q', "$tcPkg", '--changelog' );
        $in_chglog = ( grep { /\Q$tcCVE\E/ } $in_chglog1 ) ? 1 : 0;
    }
    return $in_chglog;
}

sub found_in_dnf_update {
    my $tcCVE = shift;
    my $IS_patched = run_quiet( 0, 'dnf', 'updateinfo', '--quiet', '--list', '--all', '--cve', $tcCVE );
    return ( $IS_patched ) ? 1 : 0;
}

sub kernelcare_installed {
    return ( -x '/usr/bin/kcarectl' ) ? 1 : 0;
}

# Returns 1 if KernelCare has a patch for the CVE (kpatch-cve: CVE-XXXX-XXXXX), else 0.
# --patch-info is slow, so run it once and cache the output.
sub found_in_kernelcare {
    my $tcCVE = shift;
    return 0 unless ( kernelcare_installed() );
    if ( ! defined $kcare_patchinfo ) {
        $kcare_patchinfo = run_quiet( 30, 'kcarectl', '--patch-info' );
        $kcare_patchinfo = '' unless ( defined $kcare_patchinfo );
    }
    return ( grep { /\Q$tcCVE\E/ } split( /\n/, $kcare_patchinfo ) ) ? 1 : 0;
}

sub is_installed {
    my $tcPkg = shift;
    my $is_installed=0;
    my $pkgversion=0;
    if ( $distro eq 'ubuntu' ) {
        my $installed_package=run_quiet( 0, 'dpkg-query', '-W', '-f=${binary:Package}\n', $tcPkg );
        if ( $installed_package ) {
            $is_installed=1;
        }
        return $is_installed;
    }
    else {
        my $is_installed1=run_quiet( 0, 'rpm', '-q', $tcPkg );
        chomp($is_installed1);
        my $is_installed = ! grep { /is not installed/ } $is_installed1;
        return $is_installed;
    }
}

sub get_pkg_version {
    my $tcPkg = shift;
    my $pkgversion;
    if ( $distro eq 'ubuntu' ) {
        $pkgversion=run_quiet( 0, 'dpkg-query', '-W', '-f=${Version}\n', "$tcPkg" );
    }
    else {
        $pkgversion=run_quiet( 0, 'rpm', '-q', '--queryformat', '%{Version}-%{Release}', "$tcPkg" );
    }
    # Keep the raw, unparsed command output around in case the parsed
    # version below ends up looking invalid - but only pay the cost of
    # logit() (which forks an external `date` process and writes to
    # disk on every call) when something actually looks wrong, not on
    # every single package checked during a CVE scan.
    my $raw_pkgversion = $pkgversion;
    if ( $gl_is_kernel == 0 ) {
        $pkgversion =~ s/\Q$tcPkg\E//g;
    }
    chomp($pkgversion);
    $pkgversion =~ s/\Q$tcPkg\E//g;
    $pkgversion =~ s/^(?:\.\.|\-\-)//;
    $pkgversion =~ s/\-.*//;
    $pkgversion =~ s/[0-9]\://;
    $pkgversion =~ s/[a-z][0-9]//;
    $pkgversion =~ s/(\.x86_64|\.cpanel|\.cloudlinux|p2.*|\.deb.*|\.noarch|.1ubuntu.*|ubuntu.*|\.cp\d+.*|\.el.*|\+.*)//g;
    if ( !defined($pkgversion) || $pkgversion eq '' || $pkgversion !~ /^\d/ ) {
        logit( "get_pkg_version($tcPkg) raw output: [" . ( defined($raw_pkgversion) ? $raw_pkgversion : 'undef' ) . "] parsed to: [" . ( defined($pkgversion) ? $pkgversion : 'undef' ) . "]" );
    }
    return $pkgversion;
}

sub version_compare {
    # example: return if version_compare($ver_string, qw( >= 1.2.3.3 ));
    # Must be no more than four version numbers separated by periods and/or underscores.
    my ( $ver1, $mode, $ver2 ) = @_;
    return if ( !defined($ver1) || ( $ver1 =~ /[^\._0-9]/ ) );
    return if ( !defined($ver2) || ( $ver2 =~ /[^\._0-9]/ ) );
    # Shamelessly copied the comparison logic out of Cpanel::Version::Compare
    my %modes = (
        '>' => sub {
            return if $_[0] eq $_[1];
            return _version_cmp(@_) > 0;
        },
        '<' => sub {
            return if $_[0] eq $_[1];
            return _version_cmp(@_) < 0;
        },
        '==' => sub { return $_[0] eq $_[1] || _version_cmp(@_) == 0; },
        '!=' => sub { return $_[0] ne $_[1] && _version_cmp(@_) != 0; },
        '>=' => sub {
            return 1 if $_[0] eq $_[1];
            return _version_cmp(@_) >= 0;
        },
        '<=' => sub {
            return 1 if $_[0] eq $_[1];
            return _version_cmp(@_) <= 0;
        }
    );
    return if ( !exists $modes{$mode} );
    return $modes{$mode}->( $ver1, $ver2 );
}


sub _version_cmp {
    my ( $first, $second ) = @_;
    my ( $a1,    $b1, $c1, $d1, $e1, $f1 ) = split /[\._]/, $first;
    my ( $a2,    $b2, $c2, $d2, $e2, $f2 ) = split /[\._]/, $second;
    for my $ref ( \$a1, \$b1, \$c1, \$d1, \$e1, \$f1, \$a2, \$b2, \$c2, \$d2, \$e2, \$f2,) {    # Fill empties with 0
        $$ref = 0 unless defined $$ref;
    }
    return $a1 <=> $a2 || $b1 <=> $b2 || $c1 <=> $c2 || $d1 <=> $d2 || $e1 <=> $e2 || $f1 <=> $f2;
}

sub get_suspicious_cron_strings {
    my $url = URI->new( 'https://raw.githubusercontent.com/CpanelInc/tech-CSI/master/suspicious_cron_strings.txt');
    my $ua = LWP::UserAgent->new( ssl_opts => { verify_hostname => 1 } );
    my $res       = $ua->get($url);
    my $susp_cron_strings = $res->decoded_content;
    my @susp_cron_strings = split /\n/, $susp_cron_strings;
    @susp_cron_strings = grep { /\S/ } @susp_cron_strings;
    return \@susp_cron_strings;
}

sub check_lsof_deleted {
    return unless has_command('lsof');
    my %options = (
        suspicious_binaries => [qw( memfd perfctl /tmp/kthread )],
        excluded_patterns   => [qw( dbus-brok sw-engine opcache_lock monarx-ag systemd )],
    );
    my $lsof = run_quiet( 0, 'lsof' );
    return unless $lsof;
    my @excluded = map { qr/\Q$_\E/ } @{ $options{excluded_patterns} };
    my $showHeader = 0;
    foreach my $line ( split /\n/, $lsof ) {
        next unless $line =~ /\(deleted\)/;
        my $is_excluded = grep { $line =~ $_ } @excluded;
        next if $is_excluded;
        if ( grep { $line =~ /\Q$_\E/ } @{ $options{suspicious_binaries} } ) {
            push @SUMMARY, "> Found deleted files/binaries running in memory that could be suspicious" unless ($showHeader);
            $showHeader=1;
            push @SUMMARY, "\t\\_  $line";
        }
    }

    my $showHeader=0;
    my $memory_resident_executables = `ls -la /proc/*/exe 2>/dev/null | grep deleted`;
    my @memory_resident_executables = split /\n/, $memory_resident_executables;
    return unless( $memory_resident_executables );
    for my $line ( @memory_resident_executables ) {
        push @SUMMARY, "> Found process with no associated executable (possibly memory-resident?)" unless ($showHeader);
        $showHeader=1;
        push @SUMMARY, "\t\\_  $line";
    }
}

sub check_for_sysgorat {
    # Based on Unit 42's "AI-Powered Espionage Campaign Targets
    # Government Linux Infrastructure" (Oct 2026), tracked as
    # CL-UNK-1211, which deployed the custom Go-based SysGoRAT backdoor
    # (first seen as the filename sys-control-client) alongside several
    # in-memory reverse shell techniques, GSocket tunneling, and a
    # handful of very specific renamed-binary backdoors.
    my $showHeader = 0;
    my $header_text = "> Possible SysGoRAT/CL-UNK-1211 compromise detected [ See: https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/ ]";
    my $flag = sub {
        my ($line) = @_;
        push @SUMMARY, $header_text unless ($showHeader);
        $showHeader = 1;
        push @SUMMARY, expand( CYAN "\t\\_ $line" );
    };

    #################################################################
    # 1. In-memory reverse shells: the three documented techniques, #
    #    checked against the running process list.                 #
    #################################################################
    for my $line (@process_list) {
        if ( $line =~ /mkfifo\s+\S+.*\bbash\s+-i\b.*\bnc\b/ ) {
            $flag->( "Named-pipe/netcat reverse shell pattern found running: " . RED $line );
        }
        elsif ( $line =~ m{bash\s+-i\s*>&\s*/dev/tcp/} ) {
            $flag->( "Bash /dev/tcp reverse shell pattern found running: " . RED $line );
        }
        elsif ( $line =~ /\bsocket\.socket\(/ && $line =~ /\bsubprocess\b/ && $line =~ /\bdup2\b/ ) {
            $flag->( "Python socket/subprocess reverse shell pattern found running: " . RED $line );
        }
    }

    #################################################################
    # 2. Orphaned named pipes in common drop locations - a FIFO is  #
    #    rarely used for anything legitimate and is a direct        #
    #    artifact of the netcat-based reverse shell method even     #
    #    after the shell session itself has ended.                  #
    #################################################################
    for my $dir (qw( /tmp /dev/shm /var/tmp )) {
        next unless -d $dir;
        opendir( my $dh, $dir ) or next;
        my @entries = readdir($dh);
        closedir($dh);
        for my $entry (@entries) {
            next if $entry eq '.' || $entry eq '..';
            my $path = "$dir/$entry";
            next unless -p $path;
            $flag->("Found a named pipe (FIFO) in $dir - a known artifact of netcat-based reverse shells: " . RED $path);
        }
    }

    #################################################################
    # 3. GSocket: disguised kernel-thread process name, known drop  #
    #    directory pattern, and the GSOCKET_ARGS environment        #
    #    variable the report says was used to hide connection       #
    #    parameters from ps.                                        #
    #################################################################
    if ( opendir( my $procdh, '/proc' ) ) {
        my @pids = grep { /^\d+$/ } readdir($procdh);
        closedir($procdh);
        for my $pid (@pids) {
            my $comm;
            if ( open( my $cfh, '<', "/proc/$pid/comm" ) ) {
                $comm = <$cfh>;
                close($cfh);
                chomp $comm if defined $comm;
            }
            if ( defined $comm && $comm =~ /^\[?(?:kcached|gs-dbus)\]?$/ ) {
                # A genuine kernel thread has no /proc/<pid>/exe target at
                # all. A process whose name merely mimics one (especially
                # with the literal bracket characters baked into the name
                # itself, as GSocket does here) but DOES resolve to a real
                # executable is impersonating a kernel thread.
                my $exe_target = readlink("/proc/$pid/exe");
                if ( defined $exe_target && length $exe_target ) {
                    $flag->("Found a process named '$comm' (PID $pid) disguised as a kernel thread, but it resolves to a real executable: " . RED $exe_target);
                }
            }
            if ( open( my $efh, '<', "/proc/$pid/environ" ) ) {
                local $/;
                my $environ = <$efh>;
                close($efh);
                if ( defined $environ && $environ =~ /GSOCKET_ARGS=/ ) {
                    my $note = ( $environ =~ /HISTFILE=\/dev\/null/ ) ? " (also has HISTFILE=/dev/null set, matching the report's description)" : "";
                    $flag->("Found GSOCKET_ARGS in the environment of PID $pid - known technique to hide GSocket/gs-netcat connection parameters from ps$note");
                }
            }
        }
    }
    for my $dir ( glob('/dev/shm/.gs-*') ) {
        next unless -d $dir;
        $flag->("Found a directory matching GSocket's known drop pattern: " . RED $dir);
    }

    #################################################################
    # 4. Renamed root-privilege backdoors from the report's          #
    #    "Privilege Escalation Using Open Source Tools" section.    #
    #################################################################
    my @backdoor_names = qw( .libpython-helper .libsystemd-helper .tourch );
    my @search_dirs = qw( /usr/lib /usr/lib64 /usr/local/bin /usr/bin /bin /tmp /var/tmp /dev/shm );
    push @search_dirs, "$HOMEDIR" if defined $HOMEDIR && -d $HOMEDIR;
    for my $dir (@search_dirs) {
        next unless -d $dir;
        my $found = run_quiet( 0, 'find', $dir, '-maxdepth', '3', '(', ( map { ( '-name', $_, '-o' ) } @backdoor_names ), '-false', ')' );
        next unless $found;
        for my $path ( split /\n/, $found ) {
            chomp $path;
            next unless length $path;
            my $suid_note = '';
            if ( -f $path && ( ( stat($path) )[2] & 04000 ) ) {
                $suid_note = YELLOW " [ SETUID bit set ]";
            }
            $flag->("Found a filename matching a known SysGoRAT-campaign root-shell backdoor: " . RED $path . $suid_note);
        }
    }

    #################################################################
    # 5. SysGoRAT's systemd persistence artifact.                   #
    #################################################################
    if ( -e '/etc/systemd/system/sys-update.service' ) {
        $flag->("Found /etc/systemd/system/sys-update.service - matches SysGoRAT's documented systemd persistence method");
    }

    #################################################################
    # 6. .bashrc sudo-hijack credential harvester and its log file. #
    #################################################################
    my $solarwinds_log = run_quiet( 0, 'find', ( defined $HOMEDIR ? $HOMEDIR : '/home' ), '/root', '/tmp', '/var/tmp', '-maxdepth', '3', '-iname', 'Solarwinds.StatusLog.txt' );
    if ($solarwinds_log) {
        for my $path ( split /\n/, $solarwinds_log ) {
            chomp $path;
            next unless length $path;
            $flag->("Found a file named Solarwinds.StatusLog.txt - this is the exact decoy filename the report describes being used to log harvested sudo passwords: " . RED $path);
        }
    }
    if ( -e '/root/.bashrc' && open( my $bfh, '<', '/root/.bashrc' ) ) {
        my $bashrc = do { local $/; <$bfh> };
        close($bfh);
        if ( defined $bashrc && $bashrc =~ /\bsudo\s*\(\)|alias\s+sudo\s*=/ ) {
            $flag->("root's .bashrc defines a sudo alias or function - verify it isn't a credential-harvesting sudo hijack like the one described in the report");
        }
    }

    #################################################################
    # 7. Known C2/exfiltration IP addresses and domains from the    #
    #    report's IoC list.                                         #
    #################################################################
    my @network_iocs = qw(
        45.88.188.140 198.23.185.234 138.68.244.146 185.21.136.6
        72.61.89.179 104.194.158.65 109.224.53.140 162.243.175.162
        154.93.37.228 141.164.58.87 88.80.150.232 88.119.167.57
        173.212.247.23 104.248.131.53 147.182.224.216 93.93.112.57
        192.210.183.17
    );
    my @network_domains = qw( magento.ink solidmonpe.com wibu-bau-bawang.online beraskencur.site );

    if ( has_command('ss') ) {
        my $conns = run_quiet( 0, 'ss', '-tn' );
        for my $line ( split /\n/, $conns ) {
            for my $ip (@network_iocs) {
                next unless index( $line, $ip ) != -1;
                $flag->("Found a network connection to a known SysGoRAT-campaign IP address: " . RED $ip);
                push @SUMMARY, expand("\t\t\\_ $line");
                last;
            }
        }
    }
    if ( open( my $hfh, '<', '/etc/hosts' ) ) {
        while (<$hfh>) {
            for my $dom (@network_domains) {
                next unless /\Q$dom\E/i;
                $flag->("/etc/hosts references a known SysGoRAT-campaign domain: " . RED $dom);
                last;
            }
        }
        close($hfh);
    }

    #################################################################
    # 8. Known SHA-256 hashes of webshells/scanners/backdoors from   #
    #    this campaign, checked only in common drop locations to    #
    #    keep this cheap rather than scanning the whole filesystem. #
    #################################################################
    my %known_sha256 = (
        '2bf7992e6260c1a98c709fa98ec766fb9f27692f338b30b43ac821b824fd849' => 'CVE-2025-55182 (React2Shell) vulnerability scanner',
        '27d799ceadb570bfca890d4c2572314afe57eecf14083d30409da15afdfc470' => 'CVE-2025-55182 (React2Shell) vulnerability scanner',
        'd73186cea6cf2cf3d48c09139a9d15521365aab675787b4e7a6f81767331c9f' => 'CVE-2025-55182 (React2Shell) vulnerability scanner',
        '9e45830171eb607cf2c0fc80f5cc9cc3db39bb937032136990383a595f6f151' => 'CVE-2025-55182 (React2Shell) vulnerability scanner',
        'c527b94e3d21824a674face4cd9d862e536b60ccbf54573839e3360f9918834' => 'Custom shell backdoor used for privilege escalation',
        'd94f75a70b5cabaf786ac57177ed841732e62bdcc9a29e06e5b41d9be567bcf' => 'GSocket reverse shell',
        '44e83f84a5d5219e2f7c3cf1e4f02489cae81361227f46946abe4b8d8245b87' => 'CVE-2021-4034 (PwnKit) exploit binary',
        '1505a3a727f8899b2ad343519f7bf9c438b8b802f8d6b854f5db3b52f857c76' => 'PHP web shell',
        '76c58fad4f70cf277a15a499b9a2151ac60e7a6b5c7a9ab684843dcc19f0d0a' => 'PHP web shell',
        'b1e82c6b0caea177e8bb71ad826867f509c65f0a43a651b50253e7c726566ea' => 'PHP web shell',
    );
    my $has_sha256sum = has_command('sha256sum');
    if ($has_sha256sum) {
        for my $dir (qw( /tmp /dev/shm /var/tmp )) {
            next unless -d $dir;
            opendir( my $dh, $dir ) or next;
            my @entries = readdir($dh);
            closedir($dh);
            for my $entry (@entries) {
                next if $entry eq '.' || $entry eq '..';
                my $path = "$dir/$entry";
                next unless -f $path;
                my $sum = run_quiet( 4, 'sha256sum', $path );
                my ($hash) = ( split( /\s+/, $sum ) )[0];
                next unless $hash && $known_sha256{ lc($hash) };
                $flag->("$path matches a known hash of " . YELLOW $known_sha256{ lc($hash) });
            }
        }
    }

    #################################################################
    # 9. Named PHP web shell artifact called out in the report.     #
    #################################################################
    if ( -e '/usr/lib/php/plesk_sys_driver.php' ) {
        $flag->("Found /usr/lib/php/plesk_sys_driver.php - matches the exact web shell filename/path described in the report");
    }

    return;
}

sub check_for_bpfdoor {
    my %options = (
        bpfdoor_signatures => [qw( packet_recvmsg wait_for_more_packets )],
        port_range         => [42391, 43391],
        max_findings     => 5,
    );
    foreach my $sig ( @{ $options{bpfdoor_signatures} } ) {
        my @stack_files = glob('/proc/*/stack');
        my $result;
        for my $stack_file (@stack_files) {
            $result = Cpanel::SafeRun::Errors::saferunnoerror( 0, 'grep', $sig, $stack_file );
            last if $result;
        }
        push @SUMMARY, "> Found evidence of possible BPFDoor hack: $sig" if $result;
    }
    if ( has_command('iptables') || has_command('ip6tables') ) {
        my $iptables = run_quiet( 0, 'iptables', '-L', '-n' );
        my $ip6tables = run_quiet( 0, 'ip6tables', '-L', '-n' );
        return unless $iptables || $ip6tables;
        my @lines = grep { /\d+/ } split /\n/, "$iptables\n$ip6tables";
        my ($start, $end) = @{ $options{port_range} };
        my $max    = $options{max_findings};
        my @found;
        foreach my $port ( $start .. $end ) {
            last if @found >= $max;
            my $regex = qr/\b$port\b/;
            push @found, $port if grep { $_ =~ $regex } @lines;
        }
        if (@found) {
            push @SUMMARY, "> Found evidence of BPFDoor hack: firewall allows ports "
              . join( ',', @found );
        }
    }
}

sub check_for_susp_rc_modules {
    return unless( -s '/etc/rc.modules' );
    if ( -d '/etc/rc.modules/' ) {
        push @SUMMARY, "> /etc/rc.modules is a directory - please check contents manually!\n";
        return;
    }
    my @ignore = qw( acpiphp ip_conntrack_ftp );
    my $line;
    my $showHeader=0;
    open( my $fh, '<', '/etc/rc.modules' );
    while ( <$fh> ) {
        $line = $_;
        chomp($line);
        next if ( grep { $line =~ /\Q$_\E/ } @ignore );
        push @SUMMARY, "> Possible rootkit presence in /etc/rc.modules file - contains suspicious entry." unless($showHeader);
        $showHeader=1;
        push @SUMMARY, "\t\\_ $line";
    }
    close( $fh );
}

sub check_for_lkm_rootkits {
    my @lookfor=qw( reptile_module diamorphine sysinitd syslogk );
    my $lsmod=run_quiet( 0, 'lsmod' );
    return unless defined $lsmod && length $lsmod;
    my @lsmod=split /\n/,$lsmod;
    foreach my $lkm(@lookfor) {
        chomp($lkm);
        foreach my $lsmod_line(@lsmod) {
            chomp( $lsmod_line );
            my ( $lsmodule ) = (split( /\s+/, $lsmod_line ));
            if ( $lsmodule =~ m{\Q$lkm\E} ) {
                push @SUMMARY, "> Found evidence of possible LKM rootkit " . MAGENTA $lkm . YELLOW " module loaded.";
            }
        }
    }
}

sub check_dev_shm_for_elf {
    my @searchfor=qw( ELF script );
    my $findcmd = run_quiet( 0, 'find', "/dev/shm", '-type', 'f' );
    chomp($findcmd);
    my @findcmd = split /\n/, $findcmd;
    foreach my $foundline(@findcmd) {
        my $filetype=run_quiet( 0, 'file', '-p', $foundline );
        chomp($filetype);
        foreach my $searchstring (@searchfor) {
            chomp($searchstring);
            if ( $filetype =~ m/\Q$searchstring\E/ ) {
                push @SUMMARY, "> The " . CYAN $foundline . YELLOW " file is of the type " . MAGENTA $searchstring . YELLOW " and should be investigated.";
            }
        }
    }
}

sub check_auth_keys_for_commands {
    my @searchfor=qw( authorized_keys authorized_keys2 *id_*.pub );
    foreach my $search(@searchfor) {
        chomp($search);
        my $findcmd = run_quiet( 0, 'find', "/", '-type', 'f', '-name', $search );
        my @findcmd = split /\n/, $findcmd;
        foreach my $line(@findcmd) {
            chomp($line);
            my $found = run_quiet( 0, 'grep', '-rnwl', '-e', 'command=', $line );
            chomp($found);
            push @SUMMARY, "> The file " . GREEN $found . YELLOW " contains suspicious " . CYAN "command= [openssh specific]" . YELLOW " line which could be used to create backdoors." if ( $found );
        }
    }
}

sub check_for_freedownloadmanager_malware {
    return unless( $distro eq 'ubuntu' );
    my $detection = 0;
    my @detected;
    if ( -e '/etc/apt/sources.list.d/freedownloadmanager.list' && open( my $fdm_fh, '<', '/etc/apt/sources.list.d/freedownloadmanager.list' ) ) {
        my @fdm_lines = <$fdm_fh>;
        close($fdm_fh);
        if ( grep { /deb.fdmpkg.org/ } @fdm_lines ) {
            $detection++;
            push @detected, "\t\\_ Found deb.fdmpkg.org in /etc/apt/sources.list.d/freedownloadmanager.list";
        }
    }
    if ( -e '/etc/cron.d/collect' ) {
        $detection++;
        push @detected, "\t\\_ Found presence of /etc/cron.d/collect file";
    }
    my @dirs = qw( /var/tmp /lost+found /lib /lib64 /etc/openal /etc/thermald );
    my @files = qw( crond bs atd exp_lin.so );
    for my $dir (@dirs) {
        next if !-e $dir;
        for my $file (@files) {
            my $fullpath = $dir . "/" . $file;
            stat $fullpath;
            if ( -f _ and not -z _ ) {
                $detection++;
                push @detected, "\t\\_ Found suspicious file $dir/$file";
            }
        }
    }
    my $apt_key_list = run_quiet( 0, 'apt-key', 'list' );
    if ( $apt_key_list =~ /B6D0 9383/ ) {
        $detection++;
        push @detected, "\t\\_ Found 'B6D0 9383' within the apt-key list command.";
    }
    if ( $detection ) {
        push @SUMMARY, "> Possible FreeDownloadManager Malware (Debian/Ubuntu only) found!";
        foreach my $line(@detected) {
            chomp($line);
            push @SUMMARY, "$line\n";
        }
    }
}

sub check_mounts {
    return unless( iam('cptech'));
    my $liscMounted = run_quiet( 5, 'mount' );
    my @liscMounted = split /\n/, $liscMounted;
    return unless (@liscMounted);
    foreach my $mount_line (@liscMounted) {
        if ( $mount_line =~ m/cpanel.lisc|cpsanitycheck.so/ ) {
            push( @SUMMARY, "Suspicious Mount Found:\n" . CYAN . "\t\\_  $mount_line\n" . RED "\t\\_ Send this to L3 Please!" );
        }
    }
}

sub check_for_obsolete_shadow_hashes {
    my $md5hash=run_quiet( 0, 'grep', '-c', '\$1\$', '/etc/shadow' );
    chomp($md5hash);
    if ( $md5hash > 0 ) {
        push( @INFO, "> Found $md5hash obsolete password hash(es) [MD5] in /etc/shadow file.");
        push( @INFO, CYAN "\t\\_ Run: " . WHITE "grep '\\\$1\\\$' /etc/shadow | cut -d : -f1" . CYAN " to find them.");
    }
}

sub compare_hash_of_shells {
    return unless( -f '/etc/shells' );
    my ($nologinhash)=(split( /\s+/, run_quiet( 0, 'sha1sum', '/sbin/nologin' )))[0];
    chomp($nologinhash);
    open( my $fh, '<', '/etc/shells' );
    while ( <$fh> ) {
        chomp;
        next if -l $_;
        next unless -f $_;
        next if ( $_ eq '/sbin/nologin' );
        my ($hashline,$shellfile)=(split( /\s+/, run_quiet( 0, 'sha1sum', $_ )));
        chomp($hashline);
        chomp($shellfile);
        if ( $hashline eq $nologinhash ) {
            push( @SUMMARY, "> The SHA1 hash for /sbin/nologin is identical to the one for $shellfile - Could indicate a compromise!" );
        }
    }
}

sub get_usernotifications_passwd_changes {
    my $lcUser=shift;
    my $notify_passwd_changes = run_quiet( 0, 'find', "/var/cpanel/user_notifications/$lcUser", '-iname', '*password*' );
    my @notify_passwd_changes = split /\n/, $notify_passwd_changes;
    return unless( @notify_passwd_changes );
    push @INFO, "> Found the following Change Password notifications for " . MAGENTA $lcUser . YELLOW ":";
    foreach my $line(@notify_passwd_changes) {
        my ($dataline)=(split /\//, $line)[6];
        my ($timestamp)=(split /_/, $dataline)[0];
        $dataline =~ s/\Q$timestamp\E\_//;
        $dataline =~ s/\.eml//;
        my $date = scalar localtime $timestamp;
        chomp($date);
        push @INFO, expand( CYAN "\t\\_ [ " . GREEN $date . CYAN " ] - $dataline" );
    }
}

sub get_rpm_href {
    return get_apt_href() if ( $distro eq 'ubuntu');
    return unless my $list = run_quiet( 0, 'rpm', '-qa', '--queryformat', q{%{NAME}\t%{VERSION}\t%{RELEASE}\n} );
    my %rpms;
    for my $line ( split( /\n/, $list ) ) {
        my ( $name, $version, $release ) = split( /\t/, $line );
        push @{ $rpms{$name} }, {
            'version'     => defined $version     ? $version     : '',
            'release'     => defined $release     ? $release     : '',
        };
    }
    return \%rpms;
}

sub get_apt_href {
    return unless my $list = run_quiet( 0, 'dpkg-query', '-W', '-f=${binary:Package}\t${Version}\t${Architecture}\t${Maintainer}\n' );
    my %rpms;
    for my $line ( split( /\n/, $list ) ) {
        my ( $name, $version, $arch, $maintainer ) = split( /\t/, $line );
        push @{ $rpms{$name} }, {
            'version' => defined $version ? $version : '',
            'arch' => defined $arch ? $arch : '',
            'maintainer' => defined $maintainer ? $maintainer : '',
        };
    }
    return \%rpms;
}

sub load_cve_data {
    my ( $url, $cache_path ) = @_;
    my %cve_data;

    my $content = fetch_cve_data( $url, $cache_path );
    return %cve_data unless $content;

    foreach my $line ( split /\n/, $content ) {
        chomp $line;
        next if $line =~ /^\s*#/ || $line !~ /\S/;

        if ( $line =~ /^(CVE-\d{4}-\d{4,7})\|([^|]{1,80})\|(all|ubuntu)(?:\|(\S*))?$/ ) {
            my ( $cve, $label, $scope, $version_field ) = ( $1, $2, $3, $4 // '' );

            my %fixed_versions;
            foreach my $pair ( split /,/, $version_field ) {
                if ( $pair =~ /^(\d+\.\d+):([\d.\-]+)$/ ) {
                    $fixed_versions{$1} = $2;
                }
            }

            $cve_data{$cve} = {
                label          => $label,
                scope          => $scope,
                fixed_versions => \%fixed_versions,
            };
        }
        else {
            warn "Skipping malformed CVE data line: $line\n";
        }
    }

    return %cve_data;
}

sub fetch_cve_data {
    my ($url, $cache_path) = @_;

    require LWP::UserAgent;
    my $ua = LWP::UserAgent->new( timeout => 10, ssl_opts => { verify_hostname => 1 } );
    my $resp = $ua->get($url);

    if ( $resp->is_success ) {
        my $content = $resp->decoded_content;

        # Sanity check: raw.githubusercontent.com should never return HTML.
        # If it does, GitHub is likely serving an error/redirect page instead
        # of the actual file -- don't treat that as valid CVE data.
        if ( $content =~ /^\s*<(!DOCTYPE|html)/i ) {
            warn "Fetched content looks like HTML, not raw text -- ignoring\n";
            $resp->code(999);   # force fallback to cache below
        }
        else {
            if ( open( my $fh, '>', $cache_path ) ) {
                print {$fh} $content;
                close $fh;
            }
            return $content;
        }
    }

    if ( -f $cache_path && open( my $fh, '<', $cache_path ) ) {
        local $/;
        my $content = <$fh>;
        close $fh;
        warn "Could not fetch $url, using cached copy\n";
        return $content;
    }

    warn "Could not fetch $url and no cached copy exists at $cache_path\n";
    return undef;
}

sub check_for_kernelhacks {
    my %CVE_DATA = load_cve_data(
        'https://raw.githubusercontent.com/CpanelInc/tech-CSI/refs/heads/master/kernel_vulnerability_cves.txt',
        '/var/cpanel/kernel_vulnerability_cves.cache',
    );

    unless (%CVE_DATA) {
        push @SUMMARY, expand( YELLOW "> Unable to load kernel CVE definitions; skipping check" );
        return;
    }

    my @CVES = grep {
        $CVE_DATA{$_}{scope} eq 'all'
        || ( $CVE_DATA{$_}{scope} eq 'ubuntu' && $distro eq 'ubuntu' )
    } keys %CVE_DATA;

    my $showHeader = 0;
    foreach my $cve (@CVES) {
        my $label = $CVE_DATA{$cve}{label};

        if ( $distro eq 'almalinux' || $distro eq 'cloudlinux' ) {
            my $info = Cpanel::SafeRun::Timed::timedsaferun(
                0, 'dnf', 'updateinfo', '--quiet', '--info', '--all', '--cve', $cve
            );

            if ( !defined $info || $info !~ /\S/ ) {
                push @INFO, "> Checking running kernel for various kernel CVE's (Copy/Fail, DirtyFrag, Fragnesia, ZcopyReaper)..."
                    unless ($showHeader);
                $showHeader = 1;
                push @INFO, expand( YELLOW "\t\\_ Unable to verify $cve [ $label ] (no advisory published yet)"  );
                next;
            }

            next if ( $info =~ /^\s*Installed\s*:\s*true/mi );

            push @INFO, "> Checking running kernel for various kernel CVE's (Copy/Fail, DirtyFrag, Fragnesia, ZcopyReaper)..."
                unless ($showHeader);
            $showHeader = 1;
            push @INFO, expand( CYAN "\t\\_ Vulnerable to $cve [ $label ]" );
        }
        else {    ## Ubuntu: compare running kernel version against release-specific fixed version
            my $fixed_version = $CVE_DATA{$cve}{fixed_versions}{$distro_version};

            unless ($fixed_version) {
                push @INFO, "> Checking running kernel for various kernel CVE's (Copy/Fail, DirtyFrag, Fragnesia, ZcopyReaper)..."
                    unless ($showHeader);
                $showHeader = 1;
                push @INFO, expand( YELLOW "\t\\_ Unable to verify $cve [ $label ] (no fixed version for Ubuntu $distro_version)" );
                next;
            }

            my $running_kernel = Cpanel::SafeRun::Timed::timedsaferun( 0, 'uname', '-r' );
            chomp($running_kernel);

            my $meets_fix = kernel_version_meets_fix( $running_kernel, $fixed_version );

            if ( !defined $meets_fix ) {
                # Either the running kernel string didn't parse, or it's on
                # a different kernel series than the fix data (e.g. a 22.04
                # box running the 6.8 HWE stack compared against a fix
                # expressed for the 5.15 series). The ABI counters on
                # different series aren't on the same scale, so don't guess
                # at vulnerable/patched - say so plainly instead.
                push @INFO, "> Checking running kernel for various kernel CVE's (Copy/Fail, DirtyFrag, Fragnesia, ZcopyReaper)..."
                    unless ($showHeader);
                $showHeader = 1;
                push @INFO, expand( YELLOW "\t\\_ Unable to verify $cve [ $label ] (running kernel '$running_kernel' is not on the same kernel series as the known fix '$fixed_version')" );
                next;
            }

            next if $meets_fix;   # patched

            push @INFO, "> Checking running kernel for various kernel CVE's (Copy/Fail, DirtyFrag, Fragnesia, ZcopyReaper)..."
                unless ($showHeader);
            $showHeader = 1;
            push @INFO, expand( CYAN "\t\\_ Vulnerable to $cve [ $label ]" );
        }
    }
}

sub kernel_version_meets_fix {
    my ( $running, $fixed ) = @_;

    # uname -r: "6.8.0-146-generic" -> series "6.8.0", ABI "146"
    my ( $running_series, $running_abi ) = $running =~ /^(\d+\.\d+\.\d+)-(\d+)/;
    return undef unless defined $running_abi;

    # Ubuntu "Fixed" version: "6.8.0-147.147" -> series "6.8.0", ABI "147"
    # (the trailing .147 is the upload number, which uname -r never
    # exposes, so it can't be compared and is deliberately ignored)
    my ( $fixed_series, $fixed_abi ) = $fixed =~ /^(\d+\.\d+\.\d+)-(\d+)/;
    return undef unless defined $fixed_abi;

    # A running kernel from a different series than the fixed-version data
    # (e.g. a 22.04 box on the 6.8 HWE stack, compared against a fix
    # expressed for the 5.15 series) can't be compared numerically - the
    # ABI counters for different series are unrelated scales, so a raw
    # component comparison would be meaningless. Report "can't verify"
    # instead of guessing.
    return undef unless $running_series eq $fixed_series;

    return $running_abi >= $fixed_abi ? 1 : 0;
}

sub find_mysql_bin {
    my $mysql_bin = '/usr/bin/mysql';
    $mysql_bin = '/usr/bin/mariadb' if ( -l $mysql_bin );
    return $mysql_bin;
}

sub check_email_filters {
    # Walk the account filter files in Perl rather than shelling out to
    # grep with a glob baked into a single interpolated command string
    # (which previously bypassed Cpanel::SafeRun::Timed's argument-list
    # safety and could not be relied on to avoid shell interpretation).
    my @filter_files = glob("$HOMEDIR/*/etc/*/*/filter");
    my $showHeader1 = 0;
    my $showHeader2 = 0;
    for my $filter_file (@filter_files) {
        next unless -f $filter_file && -r _;
        open( my $fh, '<', $filter_file ) or next;
        my $contents = do { local $/; <$fh> };
        close($fh);
        next unless defined $contents;
        if ( $contents =~ /\$header_from:\s*contains\s*"\@"/ ) {
            push @SUMMARY, ">Found possible suspicious email filter in $filter_file";
            push @SUMMARY, expand( "\t\\_ filter contains only an @, indicating all email to be forwarded/filtered" );
        }
        if ( $contents =~ /\$header_from:\s*contains\s*"mailer-daemon"/i ) {
            push @SUMMARY, ">Found possible suspicious email filter in $filter_file";
            push @SUMMARY, expand( "\t\\_ filter contains possible redirect of mailer-daemon" );
        }
    }
}

sub send_email {
    my $epochdate=time();
    my $date=scalar localtime( $epochdate );
    my $to='root';
    my $from='root';
    my $subject="CSI Summary Report for $date on $hostname";

    open( my $fh, '<', "$csidir/summary.txt" );
    my @data=<$fh>;
    close($fh);
    open( my $output_fh, '>', "$csidir/summary.txt" );
    foreach my $line(@data) {
        chomp($line);
        $line =~ s/\e\[[0-9;]*m//g;
        print $output_fh $line . "\n";
    }
    close($output_fh);

    use MIME::Lite;
    my $msg = MIME::Lite->new(
        From     => $from,
        To       => $to,
        Subject  => $subject,
        Type     => 'TEXT',
        Path     => "$csidir/summary.txt",
    );
    $msg->attach (
        Type => 'TEXT',
        Path => "$csidir/csi.log"
    );
    $msg->send;
}

=encoding utf-8

=head1 COPYRIGHT

Copyright 2026, Webpros, Inc. (cPanel, L.L.C.)
All rights reserved.
http://cpanel.net

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

3. Neither the name of the owner nor the names of its contributors may be used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

=head1 CSI - cPanel Security Investigator

=head1 USAGE/OPTIONS

=over

=item quick scan [DEAULT] - Perform a quick scan of the server

=item --userscan cPanelUser - Scans an individual user account.

=item --symlink - Includes a check for symlink hacks during scan.

=item --full - Performs a full scan including symlink and Yara scan.

=item --overwrite - Use already exisitng /root/CSI directory.

=item --cron - Run via cron. You can create /etc/cron.daily/csi with the contents below (one line):

=back

curl -s https://raw.githubusercontent.com/CpanelInc/tech-csi/master/csi.pl | /usr/local/cpanel/3rdparty/bin/perl - --cron

Then change the permissions to 0755 [chmod 0755 /etc/cron.daily/csi].

=cut

# EOF
