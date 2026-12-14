/**
 * Deterministic risk hints for the approver (spec §11.1). A level is a prompt to look closer, not a
 * verdict: `systemctl restart nginx` is "medium" here and can still be the last step of an attack if the
 * unit or its configuration was changed earlier. Nothing is approved or denied by this module alone.
 */
import type { Environment, RequestKind, RiskAssessment, RiskLevel } from '@sufox/shared';

const ORDER: RiskLevel[] = ['low', 'medium', 'high', 'critical'];
const max = (a: RiskLevel, b: RiskLevel): RiskLevel => (ORDER.indexOf(a) >= ORDER.indexOf(b) ? a : b);

export const basename = (cmd: string): string => cmd.split('/').pop() ?? cmd;

const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'fish', 'csh', 'tcsh', 'ash', 'busybox', 'rbash']);
const PRIV_SWITCH = new Set(['su', 'sudo', 'doas', 'pkexec', 'runuser', 'sudoedit', 'visudo']);
const INTERPRETER = /^(python|pypy|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|tclsh|wish|irb|expect|gdb|lldb|jshell|groovy|Rscript|osascript)[0-9.]*$/;
/** Programs whose job is to run another program given in their arguments. */
const LAUNCHERS = new Set([
  'env',
  'xargs',
  'nsenter',
  'chroot',
  'unshare',
  'systemd-run',
  'script',
  'screen',
  'tmux',
  'ssh',
  'nohup',
  'setsid',
  'nice',
  'ionice',
  'chrt',
  'taskset',
  'timeout',
  'stdbuf',
  'watch',
  'strace',
  'ltrace',
  'parallel',
  'flock',
  'time',
  'at',
  'batch',
  'make',
  'awk',
  'gawk',
  'mawk',
  'nawk',
  'setpriv',
  'capsh',
  'firejail',
  'bwrap',
]);
/** Interactive programs: useless without a terminal, and most can spawn a shell. */
const INTERACTIVE = new Set([
  'vi',
  'vim',
  'nvim',
  'nano',
  'pico',
  'emacs',
  'ed',
  'ex',
  'less',
  'more',
  'man',
  'view',
  'top',
  'htop',
  'mc',
  'ftp',
  'telnet',
  'mysql',
  'psql',
  'sqlite3',
  'redis-cli',
  'mongosh',
]);

export interface Escape {
  why: string;
}

/**
 * Whether this argv hands control to a shell, an interpreter or another program of the caller's choice.
 * Used by the policy to refuse such requests by default (spec §11.1: no arbitrary root shell in the MVP).
 * A guardrail, not a sandbox: a human still reviews what is left.
 */
export function shellEscape(argv: readonly string[]): Escape | null {
  const cmd = basename(argv[0] ?? '');
  const args = argv.slice(1);
  if (SHELLS.has(cmd)) return { why: `${cmd} is a shell: it can run anything` };
  if (PRIV_SWITCH.has(cmd)) return { why: `${cmd} switches user or privileges inside the approved command` };
  if (INTERPRETER.test(cmd)) return { why: `${cmd} is an interpreter: it can run anything` };
  if (LAUNCHERS.has(cmd)) return { why: `${cmd} runs another program given in its arguments` };
  if (INTERACTIVE.has(cmd)) return { why: `${cmd} is interactive and can start a shell; Sufox runs without a terminal` };
  if (cmd === 'find' && args.some((a) => ['-exec', '-execdir', '-ok', '-okdir'].includes(a))) {
    return { why: 'find -exec runs another program' };
  }
  if ((cmd === 'tar' || cmd === 'bsdtar') && args.some((a) => /^(--to-command|--checkpoint-action|--use-compress-program|--rsh-command|-I)/.test(a))) {
    return { why: 'tar is asked to run another program' };
  }
  if (cmd === 'rsync' && args.some((a) => a === '-e' || a.startsWith('--rsh'))) return { why: 'rsync -e runs another program' };
  if (cmd === 'scp' && args.some((a) => a === '-S' || a.startsWith('-oProxyCommand') || a === '-o')) return { why: 'scp options can run another program' };
  if (cmd === 'git' && args.some((a) => a === '-c' || a.startsWith('--exec-path') || a.startsWith('--upload-pack') || a.startsWith('--receive-pack'))) {
    return { why: 'git is asked to run a configured program' };
  }
  if (cmd === 'systemctl' && args.includes('edit')) return { why: 'systemctl edit opens an editor' };
  if (cmd === 'crontab' && args.includes('-e')) return { why: 'crontab -e opens an editor' };
  if ((cmd === 'docker' || cmd === 'podman' || cmd === 'nerdctl' || cmd === 'kubectl') && args.some((a) => a === 'exec' || a === 'run' || a === 'debug')) {
    if (args.includes('exec') || args.includes('run') || args.includes('debug')) {
      return { why: `${cmd} ${args.find((a) => ['exec', 'run', 'debug'].includes(a))} starts a program of the caller's choice with root-equivalent access` };
    }
  }
  return null;
}

const SECRET_PATH =
  /(^|\/)(shadow|gshadow|sudoers)(\.d)?(\/|$)|\/etc\/ssl\/private|\/\.ssh\/|id_(rsa|ed25519|ecdsa)|\.pem$|\.key$|(^|\/)\.env(\.|$)|\/etc\/(krb5\.keytab|wireguard)|credentials|secret/i;
const SYSTEM_PATH = /^\/(etc|usr|bin|sbin|lib|lib64|boot|opt|var\/lib|root|sys|proc|dev)(\/|$)/;
const AUTH_FILE =
  /^\/etc\/(sudoers(\.d\/.*)?|shadow|gshadow|passwd|group|pam\.d\/.*|ssh\/sshd_config(\.d\/.*)?|security\/.*|polkit-1\/.*|doas\.conf)$|\/\.ssh\/authorized_keys2?$|^\/root\/\.(bashrc|profile|bash_profile|zshrc)$/;
const RUNS_AS_ROOT_FILE =
  /^\/etc\/(systemd\/system\/.*|cron(\.[a-z]+)?(\/.*)?|crontab|profile(\.d\/.*)?|bash\.bashrc|environment|ld\.so\.(conf|preload)(\.d\/.*)?|rc\.local|init\.d\/.*|udev\/rules\.d\/.*|apt\/apt\.conf\.d\/.*|logrotate\.d\/.*)$|^\/(usr\/)?(local\/)?s?bin\/|^\/usr\/lib\/systemd\/|^\/var\/spool\/cron/;

const READ_ONLY = new Set([
  'ls',
  'cat',
  'head',
  'tail',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'wc',
  'stat',
  'file',
  'df',
  'du',
  'free',
  'uptime',
  'ps',
  'pgrep',
  'ss',
  'netstat',
  'lsof',
  'ip',
  'uname',
  'hostname',
  'id',
  'whoami',
  'groups',
  'date',
  'which',
  'whereis',
  'test',
  'true',
  'false',
  'echo',
  'printf',
  'journalctl',
  'dmesg',
  'lsblk',
  'blkid',
  'findmnt',
  'lscpu',
  'lsmod',
  'getent',
  'readlink',
  'realpath',
  'sha256sum',
  'md5sum',
  'diff',
  'cmp',
  'find',
  'last',
  'w',
  'who',
  'env',
  'printenv',
  'dpkg-query',
  'rpm',
  'apt-cache',
  'ufw-status',
  'timedatectl',
  'hostnamectl',
  'loginctl',
  'resolvectl',
  'nproc',
  'lsb_release',
  'tree',
  'sort',
  'uniq',
  'cut',
]);
const FILE_CHANGING = new Set([
  'cp',
  'mv',
  'ln',
  'mkdir',
  'touch',
  'tee',
  'install',
  'truncate',
  'sed',
  'rmdir',
  'rsync',
  'scp',
  'tar',
  'unzip',
  'gzip',
  'gunzip',
  'patch',
  'chgrp',
  'setfacl',
  'chattr',
  'update-alternatives',
  'ldconfig',
  'depmod',
  'sponge',
]);

function bump(state: { level: RiskLevel; reasons: string[] }, level: RiskLevel, reason: string): void {
  state.level = max(state.level, level);
  if (!state.reasons.includes(reason)) state.reasons.push(reason);
}

function commandRisk(argv: readonly string[], s: { level: RiskLevel; reasons: string[] }): boolean {
  const cmd = basename(argv[0] ?? '');
  const args = argv.slice(1);
  const words = args.filter((a) => !a.startsWith('-'));
  const sub = words[0] ?? '';
  const hasFlag = (re: RegExp) => args.some((a) => re.test(a));
  let known = true;

  switch (cmd) {
    case 'systemctl': {
      if (['status', 'is-active', 'is-enabled', 'is-failed', 'show', 'list-units', 'list-unit-files', 'list-timers', 'cat', 'list-dependencies', 'get-default'].includes(sub)) break;
      const unit = words[1] ?? '';
      if (['reboot', 'poweroff', 'halt', 'kexec', 'suspend', 'hibernate', 'rescue', 'emergency', 'isolate'].includes(sub)) {
        bump(s, 'high', 'Takes the whole machine down or changes its run level.');
      } else if (['stop', 'disable', 'mask', 'kill'].includes(sub)) {
        if (/^(ssh|sshd|systemd-networkd|NetworkManager|networking|network)(\.service|\.socket)?$/.test(unit)) {
          bump(s, 'critical', `Stopping ${unit} can cut off remote access to the server.`);
        } else bump(s, 'high', `Stops or disables ${unit || 'a unit'}: an outage until someone starts it again.`);
      } else if (['restart', 'reload', 'try-restart', 'reload-or-restart', 'start', 'enable', 'unmask', 'daemon-reload', 'daemon-reexec', 'reset-failed', 'reenable'].includes(sub)) {
        bump(s, 'medium', `Changes the state of ${unit || 'services'}. It runs whatever the unit and its configuration say now.`);
      } else if (['set-default', 'set-property', 'link', 'preset', 'revert', 'import-environment', 'set-environment'].includes(sub)) {
        bump(s, 'high', 'Changes systemd configuration.');
      } else bump(s, 'medium', 'Unrecognized systemctl action.');
      break;
    }
    case 'service':
      if (words[1] === 'status') break;
      bump(s, ['stop'].includes(words[1] ?? '') ? 'high' : 'medium', 'Changes the state of a service.');
      break;
    case 'reboot':
    case 'shutdown':
    case 'poweroff':
    case 'halt':
    case 'init':
    case 'telinit':
      bump(s, 'high', 'Takes the whole machine down.');
      break;
    case 'apt':
    case 'apt-get':
    case 'aptitude':
      if (['list', 'show', 'search', 'policy', 'depends', 'rdepends', 'changelog'].includes(sub)) break;
      if (sub === 'update') bump(s, 'low', 'Refreshes package lists.');
      else if (['upgrade', 'dist-upgrade', 'full-upgrade'].includes(sub)) bump(s, 'high', 'Upgrades installed packages: services may restart and behaviour may change.');
      else if (['remove', 'purge', 'autoremove', 'autopurge'].includes(sub)) bump(s, 'high', 'Removes packages.');
      else if (['install', 'reinstall', 'build-dep', 'satisfy'].includes(sub)) bump(s, 'medium', 'Installs packages: their install scripts run as root.');
      else bump(s, 'medium', 'Changes package state.');
      break;
    case 'dnf':
    case 'yum':
    case 'microdnf':
    case 'zypper':
      if (['list', 'info', 'search', 'repolist', 'history', 'check-update', 'provides', 'repoquery'].includes(sub)) break;
      if (['upgrade', 'update', 'distro-sync', 'system-upgrade', 'dup'].includes(sub)) bump(s, 'high', 'Upgrades installed packages.');
      else if (['remove', 'erase', 'autoremove'].includes(sub)) bump(s, 'high', 'Removes packages.');
      else bump(s, 'medium', 'Installs or changes packages: their scripts run as root.');
      break;
    case 'apk':
      if (['info', 'list', 'search', 'policy', 'version'].includes(sub)) break;
      if (sub === 'update') bump(s, 'low', 'Refreshes package lists.');
      else if (sub === 'upgrade') bump(s, 'high', 'Upgrades installed packages.');
      else if (sub === 'del') bump(s, 'high', 'Removes packages.');
      else bump(s, 'medium', 'Installs or changes packages.');
      break;
    case 'pacman':
      if (hasFlag(/^-Q/)) break;
      bump(s, hasFlag(/^-S.*u|^-R/) ? 'high' : 'medium', 'Changes installed packages.');
      break;
    case 'dpkg':
      if (hasFlag(/^(-l|-L|-s|-S|--list|--status|--get-selections|--print-architecture)$/)) break;
      bump(s, hasFlag(/^(-r|-P|--remove|--purge)$/) ? 'high' : 'medium', 'Installs or removes packages directly.');
      break;
    case 'pip':
    case 'pip3':
    case 'npm':
    case 'gem':
    case 'cargo':
    case 'snap':
    case 'flatpak':
      if (['list', 'show', 'info', 'search', 'ls', 'view', 'outdated', 'freeze'].includes(sub)) break;
      bump(s, 'medium', 'Installs or changes software system-wide; install scripts run as root.');
      break;
    case 'rm':
    case 'unlink':
    case 'shred': {
      const recursive = hasFlag(/^-[a-zA-Z]*[rR]|^--recursive$/);
      const targets = words;
      if (targets.some((t) => /^\/+$|^\/\*$|^\/(etc|usr|bin|sbin|lib|lib64|boot|var|home|root|opt|dev|proc|sys)\/?\*?$/.test(t)) || hasFlag(/^--no-preserve-root$/)) {
        bump(s, 'critical', 'Deletes a top-level system directory.');
      } else if (recursive) bump(s, 'high', 'Deletes a directory tree. There is no undo.');
      else bump(s, 'medium', 'Deletes files. There is no undo.');
      break;
    }
    case 'dd':
      bump(s, args.some((a) => /^of=\/dev\//.test(a)) ? 'critical' : 'high', 'Writes raw data; pointed at a device it destroys what is there.');
      break;
    case 'mkfs':
    case 'wipefs':
    case 'fdisk':
    case 'sfdisk':
    case 'parted':
    case 'mkswap':
    case 'cryptsetup':
    case 'lvremove':
    case 'vgremove':
    case 'pvremove':
    case 'zpool':
    case 'mdadm':
      bump(s, 'critical', 'Changes disks or file systems; data can be lost.');
      break;
    case 'useradd':
    case 'adduser':
    case 'usermod':
    case 'userdel':
    case 'deluser':
    case 'groupadd':
    case 'groupmod':
    case 'groupdel':
    case 'gpasswd':
    case 'chpasswd':
    case 'passwd':
    case 'chage':
    case 'vipw':
      bump(s, cmd === 'userdel' || cmd === 'deluser' ? 'critical' : 'high', 'Changes user accounts or who may log in.');
      if (args.some((a) => /^(sudo|wheel|admin|root|docker)$/.test(a))) bump(s, 'critical', 'Touches a group that grants root.');
      break;
    case 'chmod':
    case 'chown':
      if (hasFlag(/^-[a-zA-Z]*R|^--recursive$/)) bump(s, 'high', 'Changes permissions or ownership of a whole tree.');
      else bump(s, 'medium', 'Changes permissions or ownership.');
      if (cmd === 'chmod' && words.some((w) => /^[0-7]*[4567][0-7]{3}$|[ug]\+s|\+s/.test(w))) bump(s, 'critical', 'Sets a setuid or setgid bit: a way to become root later.');
      if (cmd === 'chmod' && words.some((w) => /^0?777$|o\+w|a\+w/.test(w))) bump(s, 'high', 'Makes files writable by everyone.');
      break;
    case 'setcap':
      bump(s, 'critical', 'Grants file capabilities: a way to gain privileges later.');
      break;
    case 'iptables':
    case 'ip6tables':
    case 'nft':
    case 'ufw':
    case 'firewall-cmd':
    case 'iptables-restore':
      if (hasFlag(/^(-L|-S|--list|--list-all|--state|-n)$/) || ['status', 'list'].includes(sub)) break;
      bump(s, hasFlag(/^(-F|--flush)$/) || ['disable', 'reset', 'flush'].includes(sub) ? 'critical' : 'high', 'Changes firewall rules; can expose services or cut off access.');
      break;
    case 'mount':
    case 'umount':
    case 'swapon':
    case 'swapoff':
    case 'sysctl':
    case 'modprobe':
    case 'insmod':
    case 'rmmod':
    case 'setenforce':
    case 'aa-disable':
    case 'aa-complain':
      if (cmd === 'sysctl' && !hasFlag(/^(-w|-p|--write|--load|--system)$/) && !args.some((a) => a.includes('='))) break;
      if (cmd === 'mount' && args.length === 0) break;
      bump(s, 'high', 'Changes kernel or system-wide settings.');
      break;
    case 'kill':
    case 'pkill':
    case 'killall':
      bump(s, 'high', 'Stops processes by signal.');
      break;
    case 'crontab':
      if (hasFlag(/^-l$/)) break;
      bump(s, 'high', 'Changes scheduled jobs that run later without approval.');
      break;
    case 'docker':
    case 'podman':
    case 'nerdctl':
    case 'docker-compose': {
      if (['ps', 'logs', 'inspect', 'images', 'version', 'info', 'stats', 'top', 'port', 'diff', 'history', 'events'].includes(sub)) break;
      if (sub === 'compose' && ['ps', 'logs', 'config', 'ls', 'images', 'top'].includes(words[1] ?? '')) break;
      const destructive = ['rm', 'rmi', 'prune', 'kill', 'down', 'stop'].some((w) => words.includes(w)) || hasFlag(/^--privileged$|^-v$|^--volume|^--pid|^--cap-add/);
      bump(s, destructive ? 'high' : 'medium', 'Container runtime access is equivalent to root on the host.');
      break;
    }
    case 'kubectl':
    case 'helm':
      if (['get', 'describe', 'logs', 'top', 'version', 'list', 'status', 'explain'].includes(sub)) break;
      bump(s, ['delete', 'drain', 'uninstall', 'rollback'].includes(sub) ? 'high' : 'medium', 'Changes cluster state.');
      break;
    case 'nginx':
    case 'apachectl':
    case 'apache2ctl':
    case 'haproxy':
    case 'caddy':
      if (hasFlag(/^(-t|-T|-v|-V|configtest|-c)$/) || ['validate', 'version', 'fmt'].includes(sub)) break;
      bump(s, 'medium', 'Signals or reloads a web server.');
      break;
    case 'certbot':
    case 'update-ca-certificates':
    case 'update-grub':
    case 'grub-install':
    case 'dracut':
    case 'update-initramfs':
    case 'locale-gen':
    case 'timedatectl':
    case 'hostnamectl':
    case 'netplan':
    case 'nmcli':
    case 'ifup':
    case 'ifdown':
      if ((cmd === 'timedatectl' || cmd === 'hostnamectl' || cmd === 'nmcli') && (args.length === 0 || ['status', 'show', 'show-timesync', 'list'].includes(sub))) break;
      bump(s, ['grub-install', 'update-grub', 'dracut', 'update-initramfs', 'netplan', 'ifdown'].includes(cmd) ? 'high' : 'medium', 'Changes system configuration.');
      break;
    case 'curl':
    case 'wget':
      if (hasFlag(/^(-o|-O|--output|--output-document|-T|--upload-file|-d|--data.*|--post-data.*|-F|--form)$/) || args.some((a) => /^-[a-zA-Z]*[oOT]/.test(a))) {
        bump(s, 'high', 'Downloads to or uploads from the server as root.');
      } else bump(s, 'low', 'Network request from the server.');
      break;
    case 'journalctl':
      if (hasFlag(/^--(vacuum|rotate|flush)/)) bump(s, 'medium', 'Deletes or rotates journal data.');
      break;
    case 'find':
      if (hasFlag(/^-delete$/)) bump(s, 'high', 'Deletes every file it matches.');
      break;
    case 'ip':
      if (words.some((w) => ['add', 'del', 'delete', 'set', 'flush', 'replace', 'change'].includes(w))) bump(s, 'high', 'Changes network configuration; can cut off access.');
      break;
    default:
      if (READ_ONLY.has(cmd)) break;
      if (FILE_CHANGING.has(cmd)) {
        bump(s, 'medium', 'Creates or changes files as root.');
        break;
      }
      known = false;
  }

  for (const a of args) {
    if (!a.startsWith('/')) continue;
    if (AUTH_FILE.test(a)) {
      const writes = !READ_ONLY.has(cmd) || cmd === 'tee';
      bump(s, writes ? 'critical' : 'high', `Touches ${a}, which decides who may log in or become root.`);
    } else if (SECRET_PATH.test(a) && (READ_ONLY.has(cmd) || FILE_CHANGING.has(cmd))) {
      bump(s, 'high', `Reads or changes ${a}, which looks like key or credential material. Its content would be returned to the agent.`);
    } else if (FILE_CHANGING.has(cmd) && RUNS_AS_ROOT_FILE.test(a)) {
      bump(s, 'high', `Changes ${a}: something root runs or loads later.`);
    } else if (FILE_CHANGING.has(cmd) && SYSTEM_PATH.test(a)) {
      bump(s, 'medium', `Changes system files under ${a.split('/').slice(0, 3).join('/')}.`);
    }
  }
  return known;
}

export interface RiskInput {
  kind: RequestKind;
  argv: readonly string[];
  runAs: string | null;
  environment: Environment;
  filePath?: string | null;
}

export function assessRisk(input: RiskInput): RiskAssessment {
  const s: { level: RiskLevel; reasons: string[] } = { level: 'low', reasons: [] };

  if (input.kind === 'file_write') {
    const path = input.filePath ?? '';
    if (AUTH_FILE.test(path)) bump(s, 'critical', `${path} decides who may log in or become root.`);
    else if (RUNS_AS_ROOT_FILE.test(path)) bump(s, 'high', `${path} is run or loaded by root later, without another approval.`);
    else if (SECRET_PATH.test(path)) bump(s, 'high', `${path} looks like key or credential material.`);
    else bump(s, 'medium', 'Replaces a file as root.');
  } else {
    const esc = shellEscape(input.argv);
    if (esc) bump(s, 'critical', `${esc.why}. The approval would cover whatever it does.`);
    const known = commandRisk(input.argv, s);
    if (!known && !esc) bump(s, 'medium', `Sufox has no rule for "${basename(input.argv[0] ?? '')}": judge it yourself.`);
    if (input.kind === 'exec') {
      if (s.level === 'critical' && !esc) s.level = 'high';
      s.reasons.push('Runs as the SSH user, without sudo.');
    } else if (input.runAs && input.runAs !== 'root') {
      s.reasons.push(`Runs as ${input.runAs}, not root.`);
    }
  }
  if (input.environment === 'production' && s.level !== 'low') s.reasons.push('This is a production server.');
  return { level: s.level, reasons: s.reasons };
}

/** Whether approving needs the host name typed out (spec §8.1: more explicit confirmation for critical actions). */
export function needsTypedConfirmation(risk: RiskAssessment, environment: Environment): boolean {
  return risk.level === 'critical' || (risk.level === 'high' && environment === 'production');
}
