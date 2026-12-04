#!/bin/bash
# Главное меню: только при интерактивном запуске без аргументов.
if [[ $# == 0 && -t 0 ]]; then
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'SpamhausBlocker' 'Блокировка сетей из Spamhaus DROP' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
    else
        printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'SpamhausBlocker' 'Блокировка сетей из Spamhaus DROP' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
    fi
    printf '%s\n' '  1. Установить / обновить' '  2. Удалить' '  0. Выход'
    read -r -p 'Выберите действие [0–2]: ' _ui_action || exit 1
    case "$_ui_action" in 1) ;; 2) set -- --uninstall ;; 0) exit 0 ;; *) printf '[ERROR] Неверный выбор.\n' >&2; exit 2 ;; esac
    unset _ui_action
fi
# SpamhausBlocker: IPv4/IPv6 DROP, ipset, UFW/iptables.
# Источник: The Spamhaus Project, https://www.spamhaus.org/drop/
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [[ $# != 0 && ( $# != 1 || $1 != --uninstall ) ]]; then echo 'Использование: SpamhausBlocker.sh [--uninstall]' >&2; exit 2; fi
if [ "$EUID" -ne 0 ]; then echo "Запустите от имени root." >&2; exit 1; fi
if ! command -v python3 >/dev/null && [[ ${1:-} != --uninstall ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 || exit 1
fi
command -v python3 >/dev/null || { echo "Установите python3." >&2; exit 1; }
umask 077
work=$(mktemp -d) || exit 1
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$work/core.py" <<'SPAMHAUS_INSTALL_PY'
import contextlib
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
STATE = Path('/etc/spamhausblocker')
UPDATER = Path('/usr/local/bin/update-spamhausblocker.sh')
UNIT = Path('/etc/systemd/system')
CONF = STATE / 'config.json'
CURRENT = STATE / 'current.json'
ATTEMPT = STATE / 'last-attempt'
LEGACY = STATE / 'ipsets.save'
LOCK = Path('/run/spamhausblocker.lock')
SETS = {4:'spamhausblocker_v4', 6:'spamhausblocker_v6'}
CHAIN = 'SPAMHAUS-BLOCK'
MARK_BEGIN = '# --- SpamhausBlocker-IPSet: begin ---'
MARK_END = '# --- SpamhausBlocker-IPSet: end ---'
UNITS = ['spamhausblocker-ipset.service','spamhausblocker-rules.service','spamhausblocker-update.service']
MIN = {4:10, 6:1}
MAX = 262144
URL = {v:f'https://www.spamhaus.org/drop/drop_v{v}.json' for v in (4,6)}


def log(level, msg):
    if len(sys.argv)>1 and sys.argv[1] in ('install','--uninstall'):
        level={'SUCCESS':'OK','WARNING':'WARN'}.get(level,level)
        colors={'INFO':'36','OK':'32','WARN':'33','ERROR':'31'}
        stream=sys.stderr if level in ('WARN','ERROR') else sys.stdout
        color=colors.get(level,'36')
        colored=stream.isatty() and os.environ.get('TERM','dumb')!='dumb' and 'NO_COLOR' not in os.environ
        prefix=f'\033[1;{color}m[{level}]\033[0m' if colored else f'[{level}]'
        print(f'{prefix} {msg}',file=stream,flush=True)
        return
    print(f'{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [{level}] {msg}', flush=True)


def run(*args, data=None, check=True, timeout=90):
    p = subprocess.run([str(x) for x in args], input=data, text=True, capture_output=True, timeout=timeout, env={**os.environ,'LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'})
    if check and p.returncode:
        raise RuntimeError(f'{args[0]} {args[1] if len(args)>1 else ""}: {p.stderr.strip() or p.stdout.strip() or p.returncode}')
    return p


def safe(p):
    p=Path(p)
    for parent in p.parents:
        if parent.is_symlink():
            # /var/run is not used; do not follow administrative aliases.
            raise RuntimeError(f'Символическая ссылка в пути: {parent}')
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1 or p.stat().st_uid != 0 or p.stat().st_mode & 0o022)):
        raise RuntimeError(f'Небезопасный файл: {p}')
    return p


def atomic(p, data, mode=None):
    p=safe(p)
    if isinstance(data,str): data=data.encode()
    if p.exists() and p.read_bytes()==data and (mode is None or stat.S_IMODE(p.stat().st_mode)==mode): return False
    st=p.stat() if p.exists() else None
    fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            if st: os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(), mode if mode is not None else (stat.S_IMODE(st.st_mode) if st else 0o600))
            f.write(data); f.flush(); os.fsync(f.fileno())
        safe(p); os.replace(tmp,p)
        dfd=os.open(p.parent,os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return True


def ensure_dir(p):
    if p.is_symlink() or any(q.is_symlink() for q in p.parents): raise RuntimeError(f'Небезопасный каталог: {p}')
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not p.is_dir() or p.stat().st_uid!=0: raise RuntimeError(f'Небезопасный каталог: {p}')
    p.chmod(0o700)


@contextlib.contextmanager
def lock(wait):
    fd=os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0: raise RuntimeError('Небезопасный lock-файл')
        until=time.monotonic()+wait
        while True:
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); break
            except BlockingIOError:
                if time.monotonic()>=until: raise RuntimeError('Другой экземпляр SpamhausBlocker выполняется')
                time.sleep(.2)
        yield
    finally: os.close(fd)


def network(s,v):
    if not isinstance(s,str) or '/' not in s: raise ValueError(f'Некорректный CIDR: {s!r}')
    n=ipaddress.ip_network(s,strict=True)
    if n.version!=v or n.prefixlen < (8 if v==4 else 16): raise ValueError(f'Слишком широкая или неверная сеть: {n}')
    if not n.is_global or n.is_multicast or n.is_loopback or n.is_link_local or n.is_unspecified:
        raise ValueError(f'Непубличная сеть: {n}')
    return str(n)


def parse_feed(raw,v,now=None,stale=False):
    now=time.time() if now is None else now
    if not isinstance(raw,str) or len(raw)>16*1024*1024: raise ValueError('Некорректный размер JSON')
    rows=[json.loads(line) for line in raw.splitlines() if line.strip()]
    if not rows or not all(isinstance(r,dict) for r in rows): raise ValueError('Ожидался JSON Lines Spamhaus')
    meta=rows[-1]
    ts=meta.get('timestamp')
    if 'cidr' in meta or not isinstance(ts,(int,float)) or isinstance(ts,bool) or not meta.get('copyright'):
        raise ValueError('Отсутствуют завершающие метаданные Spamhaus')
    if not 0<ts<=now+3600: raise ValueError('Некорректная дата списка')
    if not stale and now-ts>7*86400: raise ValueError('Список старше 7 суток')
    nets=set()
    for r in rows[:-1]:
        if r.get('type') is not None or not isinstance(r.get('sblid'),str) or not r['sblid']:
            raise ValueError('Неизвестная запись DROP')
        nets.add(network(r.get('cidr'),v))
    if not MIN[v]<=len(nets)<=MAX: raise ValueError(f'IPv{v}: недопустимое число сетей: {len(nets)}')
    return nets,ts


def parse_bundle(obj,stale=True):
    if not isinstance(obj,dict) or obj.get('schema')!=1: raise ValueError('Неверный формат снимка')
    parsed={v:parse_feed(obj['raw'][str(v)],v,stale=stale) for v in (4,6)}
    if any(time.time()-ts>93600 for _,ts in parsed.values()): log('WARNING','Сохранённый DROP старше рекомендуемого срока 26 часов; сохраняю защиту')
    return {v:parsed[v][0] for v in (4,6)}, {v:parsed[v][1] for v in (4,6)}


def read_bundle():
    if safe(CURRENT).exists():
        obj=json.loads(CURRENT.read_text()); parse_bundle(obj); return obj
    return None


def parse_save(text,v):
    result=set(); name=SETS[v]
    for line in text.splitlines():
        a=shlex.split(line)
        if not a: continue
        if a[0]=='create' and a[1:2]==[name]:
            if a[2:3]!=['hash:net'] or 'family' not in a or a[a.index('family')+1]!=('inet' if v==4 else 'inet6'): raise ValueError('Несовместимый тип ipset')
        elif a[0]=='add' and a[1:2]==[name]:
            if len(a)!=3: raise ValueError('Неожиданные параметры ipset')
            s=a[2] if '/' in a[2] else a[2]+('/32' if v==4 else '/128')
            result.add(network(s,v))
    return result


def names(): return set(run('ipset','list','-n').stdout.splitlines())


def live_sets():
    existing=names(); out={}
    for v,n in SETS.items():
        if n in existing: out[v]=parse_save(run('ipset','save',n).stdout,v)
        else: out[v]=None
    return out


def create(name,v):
    run('ipset','create',name,'hash:net','family','inet' if v==4 else 'inet6','hashsize','4096' if v==4 else '1024','maxelem',MAX)


def replace_sets(target,commit=lambda:None):
    old=live_sets(); temps={}; created=[]; swapped=[]
    try:
        for v in (4,6):
            if target[v] is None: continue
            if old[v] is None: create(SETS[v],v); created.append(v)
            if old[v]==target[v]: continue
            t=f'shb{v}_{os.getpid()}_{os.urandom(3).hex()}'
            create(t,v); temps[v]=t
            if target[v]: run('ipset','restore',data=''.join(f'add {t} {n}\n' for n in sorted(target[v])))
        for v,t in temps.items():
            run('ipset','swap',t,SETS[v]); swapped.append(v)
        actual=live_sets()
        for v in (4,6):
            if target[v] is not None and actual[v]!=target[v]: raise RuntimeError(f'IPv{v}: проверка ipset не прошла')
        commit()
    except BaseException:
        for v in reversed(swapped):
            try: run('ipset','swap',temps[v],SETS[v])
            except Exception as e: log('ERROR',f'Откат IPv{v}: {e}')
        for v in created:
            try: run('ipset','destroy',SETS[v])
            except Exception as e: log('ERROR',f'Откат создания набора: {e}')
        raise
    finally:
        for t in temps.values():
            try: run('ipset','destroy',t)
            except Exception as e: log('WARNING',f'Очистка временного набора: {e}')


def set_count(v):
    out=run('ipset','list','-t',SETS[v]).stdout
    m=re.search(r'^Number of entries:\s*(\d+)\s*$',out,re.M)
    if not m: raise RuntimeError(f'Не удалось проверить размер IPv{v}')
    return int(m[1])

def restore():
    obj=read_bundle()
    if obj: target,_=parse_bundle(obj)
    elif safe(LEGACY).exists():
        text=LEGACY.read_text(); target={v:parse_save(text,v) for v in (4,6)}
        log('WARNING','Восстановление старого снимка; IPv6 может быть пуст до загрузки JSON')
    else:
        existing=live_sets(); target={v:existing[v] or set() for v in (4,6)}
        log('WARNING','Снимок DROP отсутствует; созданы наборы, требуется обновление')
    replace_sets(target)
    if any(not target[v] for v in (4,6)): log('WARNING','Неполная защита: один или оба набора пусты')


def download():
    old=read_bundle(); now=int(time.time())
    if safe(ATTEMPT).exists():
        last=int(ATTEMPT.read_text().strip())
        if now-last<3600:
            if old is None: raise RuntimeError('Повторная загрузка разрешена только через час; полного снимка нет')
            log('INFO','Загрузка пропущена: интервал 3600 секунд'); return old
    atomic(ATTEMPT,str(now)+'\n')
    raw={}
    for v in (4,6):
        raw[str(v)]=run('curl','-fsSL','--proto','=https','--proto-redir','=https','--max-time','30','--max-filesize','16777216','-A','SpamhausBlocker/2.0 (+https://github.com/sngvy/SpamhausBlocker)',URL[v],timeout=40).stdout
    obj={'schema':1,'raw':raw,'downloaded_at':now}
    new,ts=parse_bundle(obj,stale=False)
    prior,prevts=parse_bundle(old) if old else (live_sets(),{})
    for v in (4,6):
        if v in prevts and ts[v]<prevts[v]: raise RuntimeError(f'IPv{v}: список старее предыдущего')
        if prior[v] and len(new[v])*2<len(prior[v]): raise RuntimeError(f'IPv{v}: список сократился более чем вдвое; сохраняю прежний')
    return obj


def prepare_feed_archive(obj):
    # Отдельные исходные файлы доступны для аудита; общий current.json остаётся
    # единственной точкой фиксации пары. Неудачная попытка не меняет указатель.
    raw=obj['raw']
    key=hashlib.sha256(json.dumps(raw,sort_keys=True).encode()).hexdigest()
    root=STATE/'feeds'; ensure_dir(root)
    folder=root/key; ensure_dir(folder)
    for v in (4,6): atomic(folder/f'drop_v{v}.json',raw[str(v)],0o600)
    return key


def bundle_bytes(obj):
    obj=dict(obj); obj['archive']=prepare_feed_archive(obj)
    return json.dumps(obj,ensure_ascii=False)+'\n'


def save_bundle(obj):
    # Единая атомарная точка фиксации: оба оригинальных JSON с метаданными.
    previous=read_bundle()
    if previous and previous['raw']==obj['raw'] and previous.get('archive'):
        obj=previous
    atomic(CURRENT,bundle_bytes(obj))


def refresh():
    obj=download(); target,_=parse_bundle(obj)
    replace_sets(target,lambda:save_bundle(obj))
    log('SUCCESS',f'DROP: IPv4={len(target[4])}, IPv6={len(target[6])}')


def ufw_chain(v,hook): return ('ufw6' if v==6 else 'ufw')+'-before-'+hook.lower()

HOOKS=('INPUT','OUTPUT','FORWARD')

def args_for(v,direction): return ['-m','set','--match-set',SETS[v],direction,'-j','DROP']

def block_rules(v): return [args_for(v,'src'),args_for(v,'dst')]


def strip_markers(text):
    out=[]; inside=False
    for line in text.splitlines(keepends=True):
        if line.strip()==MARK_BEGIN:
            if inside: raise ValueError('Вложенный маркер SpamhausBlocker')
            inside=True
        elif line.strip()==MARK_END:
            if not inside: raise ValueError('Непарный маркер SpamhausBlocker')
            inside=False
        elif inside:
            a=shlex.split(line)
            if a and not (len(a)==9 and a[0]=='-A' and any(a[1] in [ufw_chain(v,h) for h in HOOKS] and a[2:] in block_rules(v) for v in (4,6))):
                raise ValueError('Посторонняя строка внутри блока SpamhausBlocker')
        else: out.append(line)
    if inside: raise ValueError('Незакрытый маркер SpamhausBlocker')
    return ''.join(out)


def edit_ufw(text,v,cfg):
    text=strip_markers(text)
    if cfg['mode']!='ufw': return text
    lines=text.splitlines(keepends=True); start=None; end=None
    for i,line in enumerate(lines):
        if line.strip()=='*filter':
            if start is not None: raise ValueError('Несколько секций filter в UFW')
            start=i
        elif start is not None and end is None and line.strip()=='COMMIT': end=i
    if start is None or end is None: raise ValueError('Нет корректной секции filter в UFW')
    for h in HOOKS:
        if not any(x.startswith(':'+ufw_chain(v,h)+' ') for x in lines[start:end]): raise ValueError('Нет требуемой цепочки UFW')
    pos=next((i for i in range(start+1,end) if lines[i].lstrip().startswith('-A ')),end)
    block=[MARK_BEGIN+'\n']+['-A '+ufw_chain(v,h)+' '+' '.join(a)+'\n' for h in HOOKS for a in block_rules(v)]+[MARK_END+'\n']
    return ''.join(lines[:pos]+block+lines[pos:])


def read_rules(v):
    cmd='iptables' if v==4 else 'ip6tables'
    text=run(cmd,'-w','10','-t','filter','-S').stdout
    chains=set(); rules={}
    for line in text.splitlines():
        a=shlex.split(line)
        if a[:1] in (['-P'],['-N']): chains.add(a[1]); rules.setdefault(a[1],[])
        elif a[:1]==['-A']: rules.setdefault(a[1],[]).append(a[2:])
    return chains,rules


def legacy_chain_rule(a,v):
    if a in block_rules(v): return True
    if len(a)==4 and a[0]=='-d' and a[2:]==['-j','DROP']:
        try: return ipaddress.ip_network(a[1],strict=False).version==v
        except ValueError: pass
    return False


def owned_state(v,chains,rules):
    own={}; hs=HOOKS; allowed=set(hs)|{ufw_chain(v,h) for h in hs}
    for c,rr in rules.items():
        if c==CHAIN:
            if any(not legacy_chain_rule(a,v) for a in rr): raise RuntimeError(f'IPv{v}: неизвестные правила в {CHAIN}, не изменяю')
            continue
        for i,a in enumerate(rr,1):
            if (a==['-j',CHAIN] and c in hs) or (a in block_rules(v) and c in allowed):
                own.setdefault(c,[]).append((i,a))
            elif CHAIN in a or SETS[v] in a:
                raise RuntimeError(f'IPv{v}: сторонняя ссылка на SpamhausBlocker в {c}; требуется ручная проверка')
    return (CHAIN in chains,rules.get(CHAIN,[]),own)


def wanted(v,cfg,chains):
    if cfg['mode']=='iptables': return True,block_rules(v),{h:[(1,['-j',CHAIN])] for h in HOOKS}
    dest=[ufw_chain(v,h) for h in HOOKS]
    if any(c not in chains for c in dest): raise RuntimeError(f'IPv{v}: цепочки UFW не загружены')
    return False,[],{c:list(enumerate(block_rules(v),1)) for c in dest}


def transaction(v,current,desired):
    if current==desired: return False
    exists,rr,links=current; want,newrr,newlinks=desired
    lines=['*filter']
    if want and not exists: lines.append(':'+CHAIN+' - [0:0]')
    # Не затрагиваем другие цепочки и правила. Удаляем по полному совпадению.
    for c,items in links.items():
        for _,a in items: lines.append('-D '+c+' '+shlex.join(a))
    if exists and (not want or rr!=newrr): lines.append('-F '+CHAIN)
    if want and (not exists or rr!=newrr):
        lines.extend('-A '+CHAIN+' '+shlex.join(a) for a in newrr)
    if exists and not want: lines.append('-X '+CHAIN)
    for c,items in newlinks.items():
        for pos,a in items: lines.append(f'-I {c} {pos} '+shlex.join(a))
    lines.append('COMMIT'); data='\n'.join(lines)+'\n'
    cmd='iptables-restore' if v==4 else 'ip6tables-restore'
    run(cmd,'-w','10','--noflush','--test',data=data)
    run(cmd,'-w','10','--noflush',data=data)
    return True


def snapshot_rules():
    return {v:owned_state(v,*read_rules(v)) for v in (4,6)}


def restore_rules(snapshot):
    errors=[]
    for v in (4,6):
        try:
            cur=owned_state(v,*read_rules(v)); transaction(v,cur,snapshot[v])
            if owned_state(v,*read_rules(v))!=snapshot[v]: raise RuntimeError(f'IPv{v}: откат правил не подтверждён')
        except Exception as e: errors.append(str(e))
    if errors: raise RuntimeError('; '.join(errors))


def ensure_rules(cfg):
    if cfg['mode']=='ufw' and not ufw_active(): raise RuntimeError('UFW не активен; автоматически не включаю')
    old=snapshot_rules(); changed=[]
    try:
        for v in (4,6):
            chains,rules=read_rules(v); dest=wanted(v,cfg,chains)
            if cfg['mode']=='ufw':
                for h in HOOKS:
                    if ['-j',ufw_chain(v,h)] not in rules.get(h,[]): raise RuntimeError(f'IPv{v}: нет перехода {h} -> UFW')
            if transaction(v,owned_state(v,chains,rules),dest): changed.append(v)
            if owned_state(v,*read_rules(v))!=dest: raise RuntimeError(f'IPv{v}: правила не подтверждены')
    except BaseException:
        for v in reversed(changed):
            try: transaction(v,owned_state(v,*read_rules(v)),old[v])
            except Exception as e: log('ERROR',f'Откат правил IPv{v}: {e}')
        raise
    if changed: log('SUCCESS','Правила восстановлены: '+', '.join('IPv'+str(v) for v in changed))


def ufw_active():
    return shutil.which('ufw') is not None and run('ufw','status',check=False).stdout.startswith('Status: active')


def enabled(u): return run('systemctl','is-enabled','--quiet',u,check=False).returncode==0

def active(u): return run('systemctl','is-active','--quiet',u,check=False).returncode==0


def config():
    cfg=json.loads(safe(CONF).read_text())
    if not isinstance(cfg,dict) or cfg.get('mode') not in ('ufw','iptables'): raise ValueError('Некорректный config.json')
    return {'mode':cfg['mode']}


def clean_persistent(text,v):
    # Убираем только прежние правила Spamhaus из сохранённой секции filter.
    lines=text.splitlines(keepends=True); table=None; out=[]
    for l in lines:
        s=l.strip()
        if s.startswith('*'): table=s[1:]
        if table=='filter':
            if s.startswith(':'+CHAIN+' '): continue
            if s.startswith('-A '):
                a=shlex.split(s); c=a[1]; rule=a[2:]
                if c==CHAIN:
                    if not legacy_chain_rule(rule,v): raise ValueError('Неизвестное сохранённое правило Spamhaus')
                    continue
                if c in HOOKS and rule==['-j',CHAIN]: continue
                if c in set(HOOKS)|{ufw_chain(v,h) for h in HOOKS} and rule in block_rules(v): continue
                if CHAIN in rule or SETS[v] in rule: raise ValueError('Сторонняя сохранённая ссылка Spamhaus')
        elif s.startswith('-A ') and (CHAIN in shlex.split(s) or SETS[v] in shlex.split(s)):
            raise ValueError('Сторонняя ссылка вне filter')
        out.append(l)
        if s=='COMMIT': table=None
    return ''.join(out)


def cron_read():
    p=run('crontab','-l',check=False)
    if p.returncode and 'no crontab' not in p.stderr.lower(): raise RuntimeError('Не удалось прочитать crontab')
    return None if p.returncode else p.stdout


def cron_new(old):
    out=[]
    for line in (old or '').splitlines():
        if line.strip().startswith('#') or str(UPDATER) not in line: out.append(line); continue
        # Не удаляем чужие команды, только известное задание updater.
        if not re.match(r'^\s*(?:\S+\s+){5}'+re.escape(str(UPDATER))+r'(?:\s|$)',line):
            raise ValueError('Неизвестное cron-задание SpamhausBlocker')
    out.extend([f'30 3 * * * {UPDATER} update >> /var/log/spamhausblocker_update.log 2>&1',f'*/2 * * * * {UPDATER} ensure-rules >> /var/log/spamhausblocker_update.log 2>&1'])
    return '\n'.join(out)+'\n'


def unit_texts():
    return {
        UNITS[0]:f'''[Unit]
Description=Restore SpamhausBlocker sets before firewall
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target ufw.service netfilter-persistent.service iptables.service ip6tables.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={UPDATER} restore
[Install]
WantedBy=multi-user.target
''',
        UNITS[1]:f'''[Unit]
Description=Ensure SpamhausBlocker firewall rules
Requires={UNITS[0]}
After={UNITS[0]} ufw.service netfilter-persistent.service iptables.service ip6tables.service network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={UPDATER} ensure-rules
[Install]
WantedBy=multi-user.target
''',
        UNITS[2]:f'''[Unit]
Description=Update Spamhaus DROP on boot
After=network-online.target {UNITS[1]}
Wants=network-online.target
Requires={UNITS[1]}
[Service]
Type=oneshot
ExecStart={UPDATER} update
[Install]
WantedBy=multi-user.target
'''}


def ask_config():
    prev=None
    if safe(CONF).exists(): prev=config()
    elif safe(UPDATER).exists():
        m=re.search(r'^MODE="(ufw|iptables)"',UPDATER.read_text(),re.M)
        if m: prev={'mode':m[1]}
    default=prev['mode'] if prev else ('ufw' if ufw_active() else 'iptables')
    print('Область блокировки: входящий, исходящий и транзитный IPv4/IPv6\n\n  1. UFW\n  2. iptables (FILTER)\n')
    choice=input(f'Выберите файрвол [1–2, Enter = {1 if default=="ufw" else 2}]: ').strip() or ('1' if default=='ufw' else '2')
    if choice not in ('1','2'): raise ValueError('Неверный выбор')
    boot=enabled(UNITS[2]) or (not (UNIT/UNITS[2]).exists() and input('Обновлять список при загрузке? [y/N]: ').lower()=='y')
    return {'mode':'ufw' if choice=='1' else 'iptables'},boot


def install_self(source):
    cfg,boot=ask_config()
    # Не меняем политику/менеджер общего файрвола.
    if cfg['mode']=='ufw' and not ufw_active(): raise RuntimeError('Сначала настройте и включите UFW самостоятельно; скрипт не включает его автоматически')
    if cfg['mode']=='iptables' and ufw_active(): raise RuntimeError('Активен UFW; выберите UFW. Автоматически не переключаю файрвол')
    if cfg['mode']=='ufw' and active('netfilter-persistent.service'): raise RuntimeError('Одновременно активны UFW и netfilter-persistent; устраните конфликт вручную')
    ensure_dir(STATE/'backup')
    backup=Path(tempfile.mkdtemp(prefix=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-'),dir=STATE/'backup'))
    paths=[UPDATER,CONF,CURRENT,LEGACY,Path('/etc/logrotate.d/spamhausblocker')]+[UNIT/u for u in UNITS]+[Path('/etc/ufw/before.rules'),Path('/etc/ufw/before6.rules'),Path('/etc/iptables/rules.v4'),Path('/etc/iptables/rules.v6')]
    snapshots={}; modified=[]
    for p in paths:
        safe(p)
        if p.exists():
            st=p.stat(); snapshots[p]=(p.read_bytes(),stat.S_IMODE(st.st_mode)); shutil.copy2(p,backup/str(p).replace('/','_'))
        else: snapshots[p]=None
    newcron=not shutil.which('crontab')
    oldcron=None if newcron else cron_read()
    atomic(backup/'crontab',oldcron or '')
    crontext=cron_new(oldcron)
    oldenabled={u:enabled(u) for u in UNITS}
    # Снимки делаем до apt. При отсутствии ipset/iptables старого активного состояния нет либо его нельзя подтвердить.
    for v in (4,6):
        cmd='iptables-save' if v==4 else 'ip6tables-save'
        if shutil.which(cmd): atomic(backup/(cmd+'.txt'),run(cmd).stdout)
    if shutil.which('ipset'): atomic(backup/'ipset.txt',run('ipset','save').stdout)
    log('INFO',f'Резервные копии: {backup}')
    missing=[p for p,cmd in [('ipset','ipset'),('iptables','iptables'),('curl','curl'),('logrotate','logrotate'),('cron','crontab')] if not shutil.which(cmd)]
    if missing:
        run('apt-get','update','-qq',timeout=600)
        run('apt-get','install','-y','-qq',*missing,timeout=600)
    for cmd in ('ipset','iptables','ip6tables','iptables-restore','ip6tables-restore','curl','systemctl','crontab','logrotate'):
        if not shutil.which(cmd): raise RuntimeError(f'Нет команды {cmd}')
    if newcron: run('systemctl','enable','--now','cron.service')
    if not active('cron.service') or not enabled('cron.service'): raise RuntimeError('Служба cron должна быть активна и включена')
    if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
    oldsets=live_sets(); oldrules=snapshot_rules()
    ufw_changes={}; persist_changes={}
    for v in (4,6):
        p=Path('/etc/ufw/before.rules' if v==4 else '/etc/ufw/before6.rules')
        if p.exists(): ufw_changes[p]=edit_ufw(p.read_text(),v,cfg)
        elif cfg['mode']=='ufw': raise RuntimeError(f'Отсутствует {p}')
        p=Path(f'/etc/iptables/rules.v{v}')
        if p.exists(): persist_changes[p]=clean_persistent(p.read_text(),v)
    # До изменения конфигурации проверяем обе ленты. При сбое старую установку не трогаем.
    obj=download(); target,_=parse_bundle(obj)
    if any(not target[v] for v in (4,6)): raise RuntimeError('Не загружены оба списка')
    cron_changed=False; unit_changes=False; sets_changed=False; rules_changed=False
    def write(p,data,mode=None):
        if p not in modified: modified.append(p)
        atomic(p,data,mode)
    try:
        sets_changed=True; replace_sets(target)
        rules_changed=True; ensure_rules(cfg)
        for p,data in ufw_changes.items():
            v=6 if 'before6' in p.name else 4
            if data!=p.read_text():
                run('ip6tables-restore' if v==6 else 'iptables-restore','-w','10','--noflush','--test',data=data)
                write(p,data)
        for p,data in persist_changes.items():
            if data!=p.read_text():
                v=6 if p.name.endswith('v6') else 4
                run('ip6tables-restore' if v==6 else 'iptables-restore','-w','10','--test',data=data)
                write(p,data)
        write(CONF,json.dumps(cfg)+'\n',0o600)
        write(CURRENT,bundle_bytes(obj),0o600)
        write(UPDATER,source,0o700)
        write(Path('/etc/logrotate.d/spamhausblocker'),'/var/log/spamhausblocker_update.log {\n    daily\n    rotate 7\n    missingok\n    notifempty\n    compress\n    delaycompress\n}\n',0o644)
        unit_changes=True
        for u,data in unit_texts().items(): write(UNIT/u,data,0o644)
        run('systemctl','daemon-reload')
        for u in UNITS[:2]: run('systemctl','enable',u)
        if boot: run('systemctl','enable',UNITS[2])
        cron_changed=True; run('crontab','-',data=crontext)
        if cron_read()!=crontext: raise RuntimeError('Cron не подтверждён')
        if not all(enabled(u) for u in UNITS[:2]+([UNITS[2]] if boot else [])): raise RuntimeError('Автозапуск не подтверждён')
        if live_sets()!=target: raise RuntimeError('Наборы не подтверждены')
        ensure_rules(cfg)
    except BaseException:
        log('ERROR','Установка не завершена; откатываю изменения')
        failures=[]
        def attempt(fn):
            try: fn()
            except Exception as e: failures.append(str(e))
        if cron_changed: attempt(lambda:run('crontab','-r') if oldcron is None else run('crontab','-',data=oldcron))
        if unit_changes:
            for u in UNITS:
                if not oldenabled[u]: attempt(lambda u=u:run('systemctl','disable',u))
        if rules_changed: attempt(lambda:restore_rules(oldrules))
        if sets_changed:
            attempt(lambda:replace_sets({v:oldsets[v] if oldsets[v] is not None else set() for v in (4,6)}))
            for v in (4,6):
                if oldsets[v] is None: attempt(lambda v=v:run('ipset','destroy',SETS[v]))
        for p in reversed(modified):
            def undo(p=p):
                if snapshots[p] is None: safe(p).unlink(missing_ok=True)
                else: atomic(p,*snapshots[p])
            attempt(undo)
        if unit_changes:
            attempt(lambda:run('systemctl','daemon-reload'))
            for u in UNITS:
                if oldenabled[u]: attempt(lambda u=u:run('systemctl','enable',u))
        if failures: log('ERROR','Неполный откат: '+'; '.join(failures))
        log('INFO',f'Резервные копии сохранены: {backup}')
        raise
    log('SUCCESS',f'SpamhausBlocker настроен: {cfg["mode"]}, {" + ".join(HOOKS)}; IPv4={len(target[4])}, IPv6={len(target[6])}')
    purge_tree(backup)
    log('INFO',f"Оригинальные JSON: {STATE/'feeds'}; активный снимок: {CURRENT}")


def purge_tree(path, remove=True):
    if path.is_symlink(): raise RuntimeError(f'Небезопасный каталог {path}')
    if not path.exists(): return
    if not path.is_dir() or path.stat().st_uid!=0 or path.stat().st_mode & 0o022:
        raise RuntimeError(f'Небезопасный каталог {path}')
    # mountinfo обнаруживает также bind-mount на том же устройстве.
    mounts={Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),row.split()[4])) for row in Path('/proc/self/mountinfo').read_text().splitlines()}
    for item in mounts:
        if item==path or path in item.parents: raise RuntimeError(f'Точка монтирования {item}')
    if remove: shutil.rmtree(path)


def purge_artifacts():
    logfile=Path('/var/log/spamhausblocker_update.log')
    for p in [logfile,*logfile.parent.glob(logfile.name+'.*')]:
        if p==logfile or re.fullmatch(re.escape(logfile.name)+r'\.[0-9]+(?:\.gz)?',p.name):
            if safe(p).exists(): p.unlink()
    for path in (STATE,):
        purge_tree(path)


def uninstall_self():
    # Только современная установка: не угадываем принадлежность старых файлов.
    if safe(CONF).exists(): config()
    if safe(UPDATER).exists() and 'SPAMHAUS_PY_EOF' not in UPDATER.read_text():
        raise RuntimeError('Не подтверждён установленный обновлятор; сначала обновите установку')
    for path in (STATE,): purge_tree(path,remove=False)
    unit_files=[]; expected=unit_texts()
    for u in UNITS:
        p=safe(UNIT/u)
        fragment=run('systemctl','show','-p','FragmentPath','--value',u).stdout.strip()
        dropins=run('systemctl','show','-p','DropInPaths','--value',u).stdout.strip()
        if dropins or (fragment and fragment!=str(p)):
            raise RuntimeError(f'Чужая конфигурация службы {u}')
        if p.exists():
            if p.read_text()!=expected[u]: raise RuntimeError(f'Изменённый файл службы {u}')
            unit_files.append(p)
    local_files=[UPDATER,CONF,CURRENT,LEGACY,ATTEMPT,Path('/etc/logrotate.d/spamhausblocker')]+unit_files
    changes={}
    for v in (4,6):
        for p,is_ufw in ((Path('/etc/ufw/before.rules' if v==4 else '/etc/ufw/before6.rules'),True),(Path(f'/etc/iptables/rules.v{v}'),False)):
            if safe(p).exists():
                text=p.read_text()
                edited=strip_markers(text) if is_ufw else clean_persistent(text,v)
                if edited!=text:
                    run('iptables-restore' if v==4 else 'ip6tables-restore','-w','10','--test',*(('--noflush',) if is_ufw else ()),data=edited)
                    changes[p]=edited
    # В сторонних сохранённых файлах ссылки должны быть разобраны вручную.
    for p in (Path('/etc/iptables/ipsets'),Path('/etc/ufw/user.rules'),Path('/etc/ufw/user6.rules'),Path('/etc/ufw/after.rules'),Path('/etc/ufw/after6.rules')):
        if safe(p).exists():
            for line in p.read_text().splitlines():
                if not line.lstrip().startswith('#') and any(re.search(r'(?<![\w-])'+re.escape(x)+r'(?![\w-])',line) for x in (*SETS.values(),'SPAMHAUS-BLOCK')):
                    raise RuntimeError(f'Сторонняя сохранённая ссылка: {p}')
    oldcron=cron_read()
    known={f'30 3 * * * {UPDATER} update >> /var/log/spamhausblocker_update.log 2>&1',f'*/2 * * * * {UPDATER} ensure-rules >> /var/log/spamhausblocker_update.log 2>&1'}
    cron_lines=[]
    for line in (oldcron or '').splitlines():
        if line.strip().startswith('#') or str(UPDATER) not in line: cron_lines.append(line)
        elif line.strip() not in known: raise RuntimeError('Нестандартное задание cron')
    newcron='\n'.join(cron_lines)+ ('\n' if cron_lines else '')
    oldrules=snapshot_rules()
    empty={v:(False,[],{}) for v in (4,6)}
    live_sets()  # Проверка типов и содержимого собственных наборов.
    existing=names()
    saved_sets={n:run('ipset','save',n).stdout for n in SETS.values() if n in existing}
    snapshots={}
    for p in set(local_files)|set(changes):
        if safe(p).exists(): snapshots[p]=(p.read_bytes(),stat.S_IMODE(p.stat().st_mode))
    oldenabled={p.name:enabled(p.name) for p in unit_files}
    oldactive={p.name:active(p.name) for p in unit_files}
    print('Удаляются собственные правила, наборы, службы, cron и конфигурация. Общий firewall сохраняется. Собственные журналы, состояние и все резервные копии будут удалены.')
    if input('Подтвердите удаление [y/N]: ').strip().lower()!='y':
        log('INFO','Удаление отменено'); return
    ensure_dir(STATE/'backup')
    backup=Path(tempfile.mkdtemp(prefix='uninstall.',dir=STATE/'backup'))
    for p,(data,mode) in snapshots.items(): atomic(backup/str(p).replace('/','_'),data,0o600)
    atomic(backup/'crontab',oldcron or '')
    atomic(backup/'ipset.save',''.join(saved_sets.values()))
    for v in (4,6): atomic(backup/f'iptables-v{v}.save',run('iptables-save' if v==4 else 'ip6tables-save').stdout)
    changed=[]; removed_sets=[]; cron_changed=False; touched_units=False; rules_changed=False
    try:
        if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
        for p,(data,mode) in snapshots.items():
            if safe(p).read_bytes()!=data: raise RuntimeError(f'Файл изменился параллельно: {p}')
        touched_units=True
        for p in sorted(unit_files,key=lambda p:not p.name.endswith('.timer')):
            run('systemctl','stop',p.name)
            run('systemctl','disable',p.name)
        if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
        if newcron!=(oldcron or ''):
            cron_changed=True; run('crontab','-',data=newcron)
            if (cron_read() or '')!=newcron: raise RuntimeError('Расписание не подтверждено')
        for p,text in changes.items():
            if safe(p).read_bytes()!=snapshots[p][0]: raise RuntimeError(f'Файл изменился параллельно: {p}')
            changed.append(p); atomic(p,text,snapshots[p][1])
        rules_changed=True; restore_rules(empty)
        if snapshot_rules()!=empty: raise RuntimeError('Удаление правил не подтверждено')
        for name in saved_sets:
            result=run('ipset','list','-t',name).stdout
            if not re.search(r'^References:\s*0\s*$',result,re.M): raise RuntimeError(f'Сторонняя ссылка на ipset {name}')
        for name in saved_sets:
            run('ipset','destroy',name); removed_sets.append(name)
        for p in local_files:
            if p in snapshots:
                if safe(p).read_bytes()!=snapshots[p][0]: raise RuntimeError(f'Файл изменился параллельно: {p}')
                changed.append(p); p.unlink()
        run('systemctl','daemon-reload')
        if any(active(u) or enabled(u) for u in UNITS): raise RuntimeError('Остались активные службы')
        if set(SETS.values()) & names(): raise RuntimeError('Остались наборы ipset')
    except BaseException:
        errors=[]
        def attempt(f):
            try: f()
            except Exception as e: errors.append(str(e))
        for name in removed_sets: attempt(lambda name=name:run('ipset','restore',data=saved_sets[name]))
        for p in reversed(changed):
            attempt(lambda p=p:atomic(p,*snapshots[p]))
        if rules_changed: attempt(lambda:restore_rules(oldrules))
        if cron_changed:
            if (cron_read() or '')==newcron: attempt(lambda:run('crontab','-',data=oldcron or ''))
            else: errors.append('Crontab изменён параллельно; копия сохранена')
        if touched_units:
            attempt(lambda:run('systemctl','daemon-reload'))
            for u in oldenabled:
                if oldenabled[u]: attempt(lambda u=u:run('systemctl','enable',u))
                if oldactive[u]: attempt(lambda u=u:run('systemctl','start','--no-block',u))
        if errors: log('ERROR','Неполный откат: '+'; '.join(errors))
        log('INFO',f'Резервная копия: {backup}')
        raise
    purge_artifacts()
    log('SUCCESS','SpamhausBlocker удалён вместе с собственными данными и копиями')


def main():
    if os.geteuid()!=0: raise RuntimeError('Запустите от имени root')
    os.umask(0o077)
    cmd=sys.argv[1] if len(sys.argv)>1 else 'update'
    if cmd not in ('install','--uninstall','restore','update','ensure-rules'): raise ValueError('Использование: update-spamhausblocker.sh [update|restore|ensure-rules]')
    with lock(120 if cmd in ('install','--uninstall','restore') else 0):
        if cmd=='--uninstall':
            if __file__=='<stdin>': raise RuntimeError('Для удаления запустите установщик с --uninstall')
            uninstall_self(); return
        ensure_dir(STATE)
        if cmd=='install':
            if __file__=='<stdin>': raise RuntimeError('Используйте установщик для установки')
            source="#!/bin/bash\nexec /usr/bin/python3 - \"$@\" <<'SPAMHAUS_PY_EOF'\n"+Path(__file__).read_text()+"\nSPAMHAUS_PY_EOF\n"
            install_self(source); return
        if cmd=='restore': restore(); return
        cfg=config()
        # Лёгкая проверка правил независимо от загрузки ленты.
        existing=names()
        if any(SETS[v] not in existing for v in (4,6)):
            restore()
        elif CURRENT.exists() and any(set_count(v)==0 for v in (4,6)):
            restore()
        if cmd=='ensure-rules':
            ensure_rules(cfg)
            if any(set_count(v)==0 for v in (4,6)): raise RuntimeError('Один или оба набора DROP пусты')
            return
        try: refresh()
        finally: ensure_rules(cfg)


if __name__=='__main__':
    def interrupted(signum,frame): raise KeyboardInterrupt(f'Сигнал {signum}')
    signal.signal(signal.SIGTERM,interrupted)
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        log('ERROR',str(e) or type(e).__name__); sys.exit(1)
SPAMHAUS_INSTALL_PY
# Экран установки.
if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
    printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'SpamhausBlocker' 'Блокировка сетей из Spamhaus DROP' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
else
    printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'SpamhausBlocker' 'Блокировка сетей из Spamhaus DROP' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
fi
/usr/bin/python3 "$work/core.py" "${1:-install}"
exit $?
