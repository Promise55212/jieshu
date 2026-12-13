#!/usr/bin/env python3
# jieshu-readme-vless-abuse-v1
import os, sys, glob, re, json, time, ipaddress, subprocess, resource
from datetime import datetime
from collections import Counter, defaultdict, deque
from itertools import combinations
from zoneinfo import ZoneInfo

P=os.environ.get('PORT','')
D=os.environ.get('DAYS','')
if not (P.isdecimal() and D.isdecimal() and 1<=int(P)<=65535 and 0<=int(D)<=90):
    sys.exit('参数错误：PORT=1..65535，DAYS=0..90')
PORT=int(P)
DAYS=int(D)
CN=ZoneInfo('Asia/Shanghai')
MAX_MB=384

def safe(x,limit=125):
    return ''.join(c if c.isprintable() and c not in '\x1b\x7f' else '?' for c in str(x))[:limit]

def stamp(ts):
    return datetime.fromtimestamp(ts,CN).strftime('%Y-%m-%d %H:%M:%S')

def day(ts):
    return datetime.fromtimestamp(ts,CN).strftime('%Y-%m-%d')

def net(ip):
    a=ipaddress.ip_address(ip)
    prefix=24 if a.version==4 else 64
    return str(ipaddress.ip_network(f'{ip}/{prefix}',strict=False))

def peerip(raw):
    raw=re.sub(r'^(tcp|udp):','',raw,flags=re.I)
    if raw.startswith('['):
        h=raw[1:].split(']',1)[0]
    else:
        h=raw.rsplit(':',1)[0]
    h=h.split('%',1)[0]
    addr=ipaddress.ip_address(h)
    return str(addr.ipv4_mapped or addr) if addr.version==6 else str(addr)

def target(raw):
    host,port=raw.rsplit(':',1)
    port=int(port)
    if not 1<=port<=65535:
        raise ValueError('invalid port')
    host=host.strip('[]').lower().rstrip('.')
    if not host:
        raise ValueError('missing host')
    try:
        h=ipaddress.ip_address(host)
        return str(h),port,True
    except ValueError:
        return host,port,False

def make_stat():
    return {
        'count':0,'tcp':0,'udp':0,'first':None,'last':None,
        'days':Counter(),'day_spans':{},
        'mins':Counter(),'hours':Counter(),
        'targets':Counter(),'domains':Counter(),'ports':Counter(),
        'hostset':set(),'iphosts':set(),'portset':set(),
        'hostports':defaultdict(set),
        'smtp':0,'dns':0,'p2p':0,'tracker':0,'remote':0,
        'remotehosts':set(),'nonglobal':Counter(),'denied':0
    }

matches=[]
for f in glob.glob('/var/lib/vless-reality/temp/*.env'):
    try:
        with open(f,encoding='utf-8',errors='replace') as h:
            if any(line.strip()==f'PORT={PORT}' for line in h):
                matches.append(f)
    except OSError:
        pass

if len(matches)!=1:
    sys.exit(f'端口{PORT}对应节点数量={len(matches)}，应为1，请运行vless_audit.sh检查')

meta=matches[0]
tag=os.path.basename(meta)[:-4]
if not re.fullmatch(r'vless-temp-[A-Za-z0-9._-]+',tag):
    sys.exit('节点名称不合法')

unit=tag+'.service'
meta_values={}

with open(meta,encoding='utf-8',errors='replace') as f:
    for line in f:
        if '=' in line:
            k,v=line.strip().split('=',1)
            if k in ('CREATE_EPOCH','EXPIRE_EPOCH','IP_LIMIT','LANDING','IP_VERSION'):
                meta_values[k]=v

now=time.time()
created=meta_values.get('CREATE_EPOCH','')
if not created.isdecimal() or int(created)<=0:
    sys.exit('节点创建时间缺失或异常')

start=max(now-DAYS*86400,int(created)) if DAYS else int(created)
if start>now:
    sys.exit('节点创建时间在未来')

try:
    with open('/usr/local/etc/xray/'+tag+'.json',encoding='utf-8') as f:
        xcfg=json.load(f)
    access=xcfg.get('log',{}).get('access','默认控制台')
except (OSError,ValueError,TypeError,AttributeError):
    access='无法检查'

pat=re.compile(r'\bfrom\s+(\S+)\s+(accepted|rejected)\s+(?:(tcp|udp):)?(\S+)?',re.I)

S=defaultdict(make_stat)
top_domains=Counter()
top_ports=Counter()
top_targets=Counter()
minute_ips=defaultdict(set)
hour_ips=defaultdict(set)
day_ips=defaultdict(set)
hour_dst_ips=defaultdict(set)
hour_dst_ports=defaultdict(set)
near_pairs=Counter()
near_seen={}
recent=deque()
recent_count=Counter()

accepted=rejected=bad=unmatched=bad_json=0
first_event=last_event=None
reversed_clock=0
recent_time=-1
scanned=0
examples=[]

proc=subprocess.Popen(
    ['journalctl','-q','-u',unit,
     '--since=@'+str(int(start)),
     '--until=@'+str(int(now)),
     '-o','json','--no-pager'],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    errors='replace',
    env=dict(os.environ,TZ='Asia/Shanghai')
)

try:
    for raw in proc.stdout:
        scanned+=1

        if scanned%8192==0 and resource.getrusage(resource.RUSAGE_SELF).ru_maxrss>MAX_MB*1024:
            proc.kill()
            sys.exit(f'扫描到{scanned}行，超过{MAX_MB}MiB内存保护阈值，本次结果不完整，请缩小DAYS')

        try:
            ob=json.loads(raw)
            msg=ob.get('MESSAGE','')
            if not isinstance(msg,str):
                raise ValueError()
            ts=int(ob['__REALTIME_TIMESTAMP'])/1000000
        except (ValueError,TypeError,KeyError):
            bad_json+=1
            continue

        m=pat.search(msg)
        if not m:
            if ' accepted ' in msg or ' rejected ' in msg:
                unmatched+=1
                if len(examples)<3:
                    examples.append(safe(msg,170))
            continue

        try:
            ip=peerip(m.group(1))
        except (ValueError,IndexError):
            bad+=1
            continue

        if m.group(2).lower()=='rejected':
            rejected+=1
            S[ip]['denied']+=1
            continue

        if not m.group(3) or not m.group(4):
            bad+=1
            continue

        try:
            host,dp,is_ip=target(m.group(4))
        except (ValueError,IndexError):
            bad+=1
            continue

        proto=m.group(3).lower()
        accepted+=1
        first_event=ts if first_event is None else min(first_event,ts)
        last_event=ts if last_event is None else max(last_event,ts)

        dy=day(ts)
        minute=int(ts//60)
        hour=int(ts//3600)

        s=S[ip]
        s['count']+=1
        s[proto]+=1
        s['first']=ts if s['first'] is None else min(s['first'],ts)
        s['last']=ts if s['last'] is None else max(s['last'],ts)
        s['days'][dy]+=1
        s['mins'][minute]+=1
        s['hours'][hour]+=1

        if dy not in s['day_spans']:
            s['day_spans'][dy]=[ts,ts]
        else:
            s['day_spans'][dy][0]=min(s['day_spans'][dy][0],ts)
            s['day_spans'][dy][1]=max(s['day_spans'][dy][1],ts)

        ep=f'{proto}:{host}:{dp}'
        pp=f'{proto}/{dp}'
        s['targets'][ep]+=1
        s['ports'][pp]+=1
        s['hostset'].add(host)
        s['portset'].add(dp)

        top_targets[ep]+=1
        top_ports[pp]+=1

        if is_ip:
            s['iphosts'].add(host)
            s['hostports'][host].add(dp)
            hour_dst_ips[(ip,hour)].add(host)
            if not ipaddress.ip_address(host).is_global:
                s['nonglobal'][host]+=1
        else:
            s['domains'][host]+=1
            top_domains[host]+=1

        hour_dst_ports[(ip,hour)].add(dp)

        if proto=='tcp' and dp in (25,465,587,2525):
            s['smtp']+=1
        if dp in (53,853):
            s['dns']+=1
        if 6881<=dp<=6999 or dp in (51413,6969):
            s['p2p']+=1
        if re.search(r'(^|[.\-])(tracker|bittorrent|torrent|dht|announce)([.\-]|$)',host):
            s['tracker']+=1

        if proto=='tcp' and dp in (21,22,23,445,3389,5900,2375,6379,11211,27017):
            s['remote']+=1
            if is_ip:
                s['remotehosts'].add(host)

        minute_ips[minute].add(ip)
        hour_ips[hour].add(ip)
        day_ips[dy].add(ip)

        if ts<recent_time:
            reversed_clock+=1
            recent.clear()
            recent_count.clear()

        recent_time=ts

        while recent and recent[0][0]<ts-10:
            _,old=recent.popleft()
            recent_count[old]-=1
            if recent_count[old]==0:
                del recent_count[old]

        for other in recent_count:
            if other!=ip:
                pair=tuple(sorted((ip,other)))
                if near_seen.get(pair)!=minute:
                    near_pairs[pair]+=1
                    near_seen[pair]=minute

        recent.append((ts,ip))
        recent_count[ip]+=1

finally:
    proc.stdout.close()
    err=proc.stderr.read().strip()
    rc=proc.wait()

if rc:
    sys.exit('Journal读取失败：'+safe(err,350))

pair_mins=Counter()
pair_days=defaultdict(set)
pair_span={}
crowded=[]
overlap_mins=Counter()

for minute,ips in minute_ips.items():
    if len(ips)<2:
        continue

    for ip in ips:
        overlap_mins[ip]+=1

    if len(ips)>128:
        crowded.append((minute,len(ips),tuple(sorted(ips))))
        continue

    for pair in combinations(sorted(ips),2):
        pair_mins[pair]+=1
        pair_days[pair].add(day(minute*60))
        if pair not in pair_span:
            pair_span[pair]=[minute,minute]
        else:
            pair_span[pair][0]=min(pair_span[pair][0],minute)
            pair_span[pair][1]=max(pair_span[pair][1],minute)

rank=sorted(S,key=lambda ip:(-S[ip]['count'],-S[ip]['denied'],ip))

print('\n'+'='*72)
print(f'VLESS 滥用与共享深度审计 | 端口 {PORT}')
print('='*72)
print('节点:',unit)
print('类型:',meta_values.get('LANDING','普通/未标注'))
print('IP_LIMIT:',meta_values.get('IP_LIMIT','未知'))
print('查询范围:', '节点创建以来' if DAYS==0 else str(DAYS)+'天')
print('开始:',stamp(start))
print('结束:',stamp(now))
print('实际最早记录:',stamp(first_event) if first_event else '无')
print('实际最近记录:',stamp(last_event) if last_event else '无')
print('访问日志配置:',access)
print('成功代理连接:',format(accepted,','))
print('拒绝记录:',format(rejected,','))
print('不同来源IP:',len(S))
print('解析失败:',bad,'JSON异常:',bad_json,'其他格式:',unmatched)
print('日志时间倒退:',reversed_clock)

if examples:
    print('未识别日志样例:')
    for x in examples:
        print(' ',x)

if access=='none':
    print('警告：Xray访问日志被禁用')

if not accepted:
    print('警告：无成功代理记录，不代表无人使用')

print('\n【1/9 全部来源IP与访问详情】')

for i,ip in enumerate(rank,1):
    s=S[ip]
    peak=max(s['mins'].values(),default=0)
    flags=[]

    if s['smtp']:
        flags.append('SMTP='+str(s['smtp']))
    if s['p2p'] or s['tracker']:
        flags.append('P2P线索='+str(s['p2p']+s['tracker']))
    if len(s['remotehosts'])>=20 and s['remote']>=40:
        flags.append('远程端口大量多目标')
    if any(len(hour_dst_ips[(ip,h)])>=40 and len(hour_dst_ports[(ip,h)])>=12 for h in s['hours']):
        flags.append('疑似端口/主机扫描')
    if s['dns']>=500:
        flags.append('高频DNS='+str(s['dns']))
    if s['nonglobal']:
        flags.append('非公网目标='+str(sum(s['nonglobal'].values())))
    if any(len(v)>15 for v in s['hostports'].values()):
        flags.append('同目标IP多端口')
    if peak>=120:
        flags.append('高频连接='+str(peak)+'/分钟')
    if overlap_mins[ip]>=3:
        flags.append('多IP同分钟='+str(overlap_mins[ip]))

    print('\n'+'-'*72)
    print(f'{i}. {ip}')
    print('连接:',format(s['count'],','),'TCP:',format(s['tcp'],','),'UDP:',format(s['udp'],','))
    print('拒绝:',s['denied'])
    print('活跃:',len(s['days']),'天',len(s['mins']),'分钟')
    print('首次:',stamp(s['first']) if s['first'] else '-')
    print('最近:',stamp(s['last']) if s['last'] else '-')
    print('独立目标:',len(s['hostset']))
    print('独立目标IP:',len(s['iphosts']))
    print('目标端口种类:',len(s['portset']))
    print('峰值:',peak,'次/分钟')
    print('风险标记:','；'.join(flags) if flags else '未触发阈值，不代表没有风险')

    if s['nonglobal']:
        print('\n  非公网目标TOP10:')
        for pos,(host,num) in enumerate(s['nonglobal'].most_common(10),1):
            print(f'    {pos:2}. {safe(host,100)}  ({num:,}次)')

    multis=sorted(((len(v),k) for k,v in s['hostports'].items() if len(v)>=10),reverse=True)
    if multis:
        print('\n  同一目标IP多端口TOP10:')
        for pos,(cnt,host) in enumerate(multis[:10],1):
            print(f'    {pos:2}. {safe(host,100)}  ({cnt:,}个端口)')

    print('\n  访问目标TOP15（每个目标独立一行）:')
    for pos,(host,num) in enumerate(s['targets'].most_common(15),1):
        print(f'    {pos:2}. {safe(host,105)}  ({num:,}次)')
    rest=len(s['targets'])-15
    if rest>0:
        print(f'    其余{rest:,}种目标未展开，已全部计入统计')

if not rank:
    print('暂无成功代理连接记录')

print('\n【2/9 多IP共享嫌疑分析】')
print('不同IP出现的分钟:',sum(len(x)>=2 for x in minute_ips.values()))
print('不同IP出现的小时:',sum(len(x)>=2 for x in hour_ips.values()))

print('\n10秒以内不同来源IP建立连接的组合:')
for pair,k in near_pairs.most_common():
    cross=net(pair[0])!=net(pair[1])
    print(pair[0],'+',pair[1])
    print('  重叠分钟:',k)
    print('  网段:', '不同网段' if cross else '相同网段')
if not near_pairs:
    print('无')

print('\n同一分钟不同来源IP累计重叠:')
for pair,k in pair_mins.most_common():
    lo,hi=pair_span[pair]
    cross=net(pair[0])!=net(pair[1])
    print('\n',pair[0],'+',pair[1])
    print('  重叠:',k,'分钟')
    print('  跨越:',len(pair_days[pair]),'天')
    print('  首次:',stamp(lo*60))
    print('  最近:',stamp(hi*60))
    print('  网段:', '不同网段' if cross else '相同网段')
    if k>=3 and len(pair_days[pair])>=2 and cross:
        print('  标记:优先核对共享')
if not pair_mins:
    print('无')

if crowded:
    print('\n超过128个IP的分钟（跳过两两组合，保留全部IP）:')
    for m,k,ips in sorted(crowded,reverse=True):
        print(stamp(m*60),k,'个')
        for ip in ips:
            print(' ',ip)

print('\n同一分钟最多不同IP:',max((len(x) for x in minute_ips.values()),default=0))
print('\n多IP同分钟TOP30:')
shown=0
for m,ips in sorted(minute_ips.items(),key=lambda x:(-len(x[1]),-x[0])):
    if len(ips)<2:
        break
    print(stamp(m*60),'|',len(ips),'个来源IP')
    for ip in sorted(ips):
        print(' ',ip)
    shown+=1
    if shown>=30:
        break

print('\n【3/9 每日来源IP与活动时段】')
for dy in sorted(day_ips):
    print('\n',dy,'|',len(day_ips[dy]),'个来源IP')
    for ip in sorted(day_ips[dy],key=lambda x:(-S[x]['days'][dy],x)):
        a,b=S[ip]['day_spans'][dy]
        print(' ',ip)
        print('   连接:',format(S[ip]['days'][dy],','))
        print('   首次:',stamp(a)[11:],'最近:',stamp(b)[11:])

print('\n【4/9 常见滥用用途与异常端口】')
kinds=[
    ('SMTP发信端口25/465/587/2525','smtp'),
    ('P2P常见端口','p2p'),
    ('Tracker/DHT域名特征','tracker'),
    ('DNS端口53/853','dns'),
    ('远程登录与数据库端口','remote')
]
for title,kind in kinds:
    print('\n',title)
    found=False
    for ip in rank:
        if S[ip][kind]:
            found=True
            print(' ',ip,':',S[ip][kind],'次')
            print('  该来源IP目的端口TOP15:')
            for pos,(pp,num) in enumerate(S[ip]['ports'].most_common(15),1):
                print(f'    {pos:2}. {pp}  ({num:,}次)')
    if not found:
        print(' 无')

print('\n每个IP的目标离散度:')
for ip in rank:
    hs=[(len(hour_dst_ips[(ip,h)]),len(hour_dst_ports[(ip,h)]),h) for h in S[ip]['hours']]
    a,b,h=max(hs,default=(0,0,0))
    c,e,q=max(hs,key=lambda x:x[1],default=(0,0,0))
    print(ip)
    print('  单小时最多不同目标IP:',a)
    print('  当时不同目标端口:',b)
    print('  单小时最多不同目标端口:',e)

print('\n【5/9 全局访问排行TOP30】')
for name,c in [('域名',top_domains),('目标',top_targets)]:
    print('\n',name,'| 总种类:',len(c))
    for pos,(k,v) in enumerate(c.most_common(30),1):
        print(f'  {pos:2}. {safe(k,110)}  ({v:,}次)')

print('\n【6/9 每个来源IP连接峰值TOP3】')
for ip in rank:
    s=S[ip]
    print('\n',ip,'| 活跃:',len(s['days']),'天')
    for m,v in s['mins'].most_common(3):
        print('  ',stamp(m*60),f'{v:,}次/分钟')

print('\n【7/9 当前ESTABLISHED TCP连接】')
try:
    r=subprocess.run(
        ['ss','-Htn','state','established',f'( sport = :{PORT} )'],
        capture_output=True,text=True,errors='replace',timeout=8
    )
    if r.returncode:
        print('ss查询失败:',safe(r.stderr,170))
    else:
        peers=Counter()
        invalid=0
        for line in r.stdout.splitlines():
            try:
                peers[peerip(line.split()[-1])]+=1
            except (ValueError,IndexError):
                invalid+=1
        for ip,k in peers.most_common():
            print(' ',ip,k,'条')
        print('当前不同来源IP:',len(peers))
        print('当前已建立TCP连接:',sum(peers.values()))
        print('无法解析:',invalid)
        if len(peers)>=2:
            print('注意：当前多个IP有TCP连接，不等于证明多人共享')
except (OSError,subprocess.TimeoutExpired) as e:
    print('ss查询不可用:',safe(e))

print('\n【8/9 目标协议/端口统计（独立板块）】')
print('\n全局目标协议/端口TOP30：')
for pos,(pp,num) in enumerate(top_ports.most_common(30),1):
    print(f'  {pos:2}. {pp}  ({num:,}次)')
if not top_ports:
    print('  暂无可统计记录')
for ip in rank:
    print(f'\n来源IP：{ip}')
    print('  目标协议/端口（全部逐行）：')
    for pos,(pp,num) in enumerate(S[ip]['ports'].most_common(),1):
        print(f'    {pos:2}. {pp}  ({num:,}次)')
    if not S[ip]['ports']:
        print('    无成功代理连接的目标端口记录')

print('\n【9/9 统计边界与只读说明】')
print('全部可解析来源IP和连接均已参加统计。')
print('TOP访问目标仅限制展示条数，不限制统计范围。')
print('10秒内连接不等于真正同时在线。')
print('连接次数不等于流量大小或网页打开次数。')
print('SMTP、P2P、扫描指标只是风险线索，不能直接证明滥用。')
print('普通443端口也可能承载P2P流量。')
print('无法恢复未保留的历史日志。')
print('防火墙提前拦截的连接可能不产生Xray访问记录。')
print('本命令不修改节点、配额、WG、限速、防火墙或服务。')
print('\n审计完成。')
