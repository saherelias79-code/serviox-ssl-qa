"""Check one fixed public test site. Never print page contents or DNS values."""
import base64
import urllib.request
import hashlib, http.client, ipaddress, json, math, os, re, socket, ssl, subprocess, sys, time
from datetime import datetime, timezone
from html.parser import HTMLParser

DAY = 86400
HTTP_TIMEOUT_SECONDS = 30
TIMEOUT_RETRY_DELAYS = (3, 6)

def require(ok, reason):
    if not ok: raise Guard(reason)
class Guard(ValueError): pass

def encode(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
def digest(x): return hashlib.sha256(x).hexdigest()
def utc(t): return datetime.fromtimestamp(t, timezone.utc).isoformat()

HOST = "www.sxil-d9f7dbea47c2447.dynv6.net"
OWNER = "saherelias79-code"
REPO = OWNER + "/serviox-ssl-qa"
EXPECTED_MARKER = "eb4ec2a69a34eb89a6c1a56d7424c01d5773167f74df5b3fe0d099ac78bae57c"
EXPECTED_ROUTE = "2923b0748c92ca682cc80f1a3dbec2a388215aea1987fbb25d68228d194d2350"

class Meta(HTMLParser):
    def __init__(self):
        super().__init__()
        self.canonical=[]; self.robots=[]; self.og=[]
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        if tag=='meta' and d.get('name')=='robots':self.robots.append(d.get('content'))
        if tag=='meta' and d.get('property')=='og:url':self.og.append(d.get('content'))
        if tag=='link' and d.get('rel')=='canonical':self.canonical.append(d.get('href'))

def public_body(html):
    url='https://'+HOST+'/'
    m=Meta();m.feed(html)
    require(m.robots==['noindex,nofollow'] and m.canonical==m.og==[url], 'canonical_or_indexing')

    markers=re.findall(r'[a-zA-Z0-9]+ QA [a-f0-9]{16} A',html)
    require(markers and all(digest(s.encode())==EXPECTED_MARKER for s in markers),'wrong_site')

def public_socket(addr, timeout, source):
    ips=list(dict.fromkeys(x[4][0] for x in socket.getaddrinfo(addr[0],443,type=socket.SOCK_STREAM)))
    require(ips and all(ipaddress.ip_address(ip).is_global and
        not ipaddress.ip_address(ip).is_multicast and '%' not in ip for ip in ips),'unsafe_dns')
    # Connect numerically only after filtering the full answer. HTTPS retains
    # the requested hostname for SNI and certificate checks.
    error = 'connection_failure'
    for ip in ips[:4]:
        try: return socket.create_connection((ip,443),timeout,source)
        except TimeoutError: error = 'connection_timeout'
        except ConnectionRefusedError: error = 'connection_refused'
        except OSError: error = 'connection_failure'
    raise Guard(error)

def key_type(der):
    # The local Node distribution parses the public DER in memory.
    js="process.stdout.write(new (require('node:crypto').X509Certificate)(require('node:fs').readFileSync(0)).publicKey.asymmetricKeyType)"
    kind=subprocess.check_output(['node','-e',js],input=der,stderr=subprocess.DEVNULL,timeout=8,env={'PATH':os.environ['PATH']}).decode()
    require(kind in {'ec','rsa','rsa-pss','ed25519','ed448'},'unknown_key_type')
    return kind

def certificate(sock,host):
    peer=sock.getpeercert()
    require(('DNS',host) in peer.get('subjectAltName',()),'wrong_san')
    der=sock.getpeercert(binary_form=True)
    issuer=','.join(v for group in peer['issuer'] for k,v in group if k=='commonName')
    require(re.fullmatch(r'[A-Za-z0-9 +,()/._-]{1,160}',issuer) and
            re.fullmatch(r'[a-fA-F0-9]{1,96}',peer['serialNumber']), 'unsafe_issuer_or_serial')
    return dict(sha256=digest(der),keyType=key_type(der),issuerCN=issuer,
                serial=peer['serialNumber'][:100],tls=sock.version(),
                start=int(ssl.cert_time_to_seconds(peer['notBefore'])),
                end=int(ssl.cert_time_to_seconds(peer['notAfter'])))

def sample():
    require(not any(os.getenv(k) for k in ('SSLKEYLOGFILE','NODE_OPTIONS','NODE_V8_COVERAGE','NODE_COMPILE_CACHE')), 'unsafe_debug_environment')
    ctx=ssl.create_default_context()
    require(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED,'untrusted_tls')
    conn=http.client.HTTPSConnection(HOST,timeout=12,context=ctx)
    conn._create_connection=public_socket
    phase = 'tls'
    try:
        conn.connect()
        cert=certificate(conn.sock,HOST)
        require(cert['tls'] in ('TLSv1.2','TLSv1.3'),'old_tls')
        phase = 'http'
        conn.sock.settimeout(HTTP_TIMEOUT_SECONDS)
        conn.request('GET','/',headers={'User-Agent':'QA-Certificate-Observer/1'})
        r=conn.getresponse()
        require(r.status==200,'http_status_'+str(r.status) if 100<=r.status<=599 else 'http_failure')
        require('no-store' in (r.getheader('cache-control') or '').lower(),'unexpected_cache')
        raw=r.read(6*1024*1024+1)
        require(len(raw)<=6*1024*1024,'response_too_large')
        public_body(raw.decode('utf-8'))
        return cert
    except socket.gaierror:
        raise Guard('address_resolution_failure')
    except ssl.SSLCertVerificationError as e:
        raise Guard('certificate_invalid_'+str(e.verify_code))
    except ssl.SSLError as e:
        raise Guard(TLS_ERRORS.get(getattr(e,'reason',None),'tls_failure'))
    except TimeoutError:
        raise Guard(phase+'_timeout')
    except ConnectionError:
        raise Guard(phase+'_connection_lost')
    except (http.client.HTTPException, UnicodeDecodeError):
        raise Guard('http_failure')
    finally:conn.close()

def assess(rows,cert,t):
    require(set(cert)=={'sha256','serial','keyType','issuerCN','start','end','tls'}
        and re.fullmatch('[a-f0-9]{64}',cert['sha256'])
        and re.fullmatch('[a-fA-F0-9]{1,96}',cert['serial'])
        and re.fullmatch(r'[A-Za-z0-9 +,()/._-]{1,160}',cert['issuerCN'])
        and cert['keyType'] in {'ec','rsa','rsa-pss','ed25519','ed448'}
        and cert['tls'] in ('TLSv1.2','TLSv1.3')
        and type(cert['start'])==type(cert['end'])==int,'unsafe_certificate')
    require(cert['start']<=t<cert['end'],'invalid_validity')
    days=math.floor((cert['end']-t)/DAY)
    checkpoint=next((d for d in [1,3,7,14,30] if cert['end']-t<=d*DAY),None)
    good=[r for r in rows if r['ok']]
    peers=[r for r in good if r['cert']['keyType']==cert['keyType']]
    seen=[r for r in peers if r['cert']['sha256']==cert['sha256']]
    high=max((r['cert']['end'] for r in peers),default=0)
    alerts=[]
    if checkpoint and (not seen or seen[-1]['checkpoint'] != checkpoint):
        alerts.append('expiry_within_'+str(checkpoint)+'d')
    if not good: event='baseline'
    elif not peers: event='additional_key_type'
    elif seen:
        event='known_variant' if good[-1]['cert']['sha256']!=cert['sha256'] else 'unchanged'
        first=seen[0]
        if (first['event']=='renewal_candidate' and t-first['epoch']>=DAY and
            not any(r['event']=='candidate_seen_again' for r in seen)):
            event='candidate_seen_again'
    elif cert['start']>peers[0]['epoch'] and cert['end']>high and all(r['cert']['serial']!=cert['serial'] for r in peers):
        event='renewal_candidate'
    else:event='other_variant'
    if event in ('renewal_candidate','candidate_seen_again','other_variant','additional_key_type'):
        alerts.append('review_'+event)
    if cert['end']<high:alerts.append('shorter_validity_variant')
    if good and t-good[-1]['epoch']>26*3600:alerts.append('observation_gap')
    if rows and not rows[-1]['ok']:alerts.append('recovered_after_error')
    return dict(ok=True,event=event,alerts=alerts,daysRemaining=days,checkpoint=checkpoint,
                notBefore=utc(cert['start']),notAfter=utc(cert['end']),cert=cert)

DNS_JS = """
const {Resolver} = require("node:dns/promises");
const dns = new Resolver({timeout: 1800, tries: 2});
const host = process.argv[1], challenge = "_acme-challenge."+host;
async function query(n, method) {
  try { return await dns[method](n); }
  catch(e) {
    if (["ENODATA","ENOTFOUND"].includes(e.code)) return [];
    return e.code === "ETIMEOUT" ? "timeout" : "failure";
  }
}
(async () => {
  const [route, delegation, caa] = await Promise.all([
    query(host,"resolveCname"), query(challenge,"resolveCname"),
    query(host.split(".").slice(1).join("."),"resolveCaa")]);
  const txt = delegation.length ? [] : await query(challenge,"resolveTxt");
  console.log(JSON.stringify({route, delegation, caa,
    txt:Array.isArray(txt) ? txt.map(row => row.join("")) : txt}));
})().catch(() => process.exit(1));
"""

def dns_sample():
    raw = subprocess.check_output(['node','-e',DNS_JS,HOST], timeout=14,
                                  stderr=subprocess.DEVNULL, env={'PATH':os.environ['PATH']})
    records = json.loads(raw)
    summary = {}
    for key, values in records.items():
        if values in ('timeout','failure'):
            summary[key] = values
            continue
        if key in ('route','delegation'):
            values = [x.lower().rstrip('.') for x in values]
        if key=='route' and len(values)==1 and digest(values[0].encode())==EXPECTED_ROUTE:
            continue
        summary[key] = digest(encode(sorted(values,key=encode))) if values else None
    return summary

def confirm_empty_caa():
    # Only for resolver ETIMEOUT. Keep the HTTPS hostname for SNI and
    # certificate verification. Disable curlrc, inherited credentials and
    # proxies. Do not follow redirects or surface the response contents.
    parent = HOST.split('.',1)[1]
    env = {'PATH':os.environ['PATH']}
    if os.name=='nt':
        env['SystemRoot'] = os.environ['SystemRoot']
    for host, ip, path in (('dns.google','8.8.8.8','resolve'),
                           ('cloudflare-dns.com','1.1.1.1','dns-query')):
        try:
            raw = subprocess.check_output([
                'curl','-q','--silent','--fail','--max-time','5','--max-filesize','16384',
                '--resolve',f'{host}:443:{ip}','--header','Accept: application/dns-json',
                '--write-out','\n%{http_code}',f'https://{host}/{path}?name={parent}&type=257',
            ], timeout=6, stderr=subprocess.DEVNULL, env=env)
            body, status = raw.rsplit(b'\n',1)
            if status!=b'200' or len(body)>16384:
                return False
            response = json.loads(body)
            if (type(response['Status']) is not int or response['Status']!=0
                    or response['TC'] is not False or response.get('Answer',[])!=[]
                    or response.get('Additional',[])!=[] or 'Alias' in response):
                return False
            question, = response['Question']
            if (question['type']!=257 or question['name'].lower() not in (parent,parent+'.')
                    or any(record['type']!=6 for record in response.get('Authority',[]))):
                return False
        except (OSError,subprocess.SubprocessError,ValueError,TypeError,KeyError,AttributeError):
            return False
    return True

TLS_ERRORS = {
    'TLSV1_ALERT_UNRECOGNIZED_NAME':'tls_unrecognized_name',
    'SSLV3_ALERT_HANDSHAKE_FAILURE':'tls_handshake_failure',
    'TLSV1_ALERT_INTERNAL_ERROR':'tls_internal_error',
    'UNEXPECTED_EOF_WHILE_READING':'tls_unexpected_eof',
    'TLSV1_ALERT_PROTOCOL_VERSION':'tls_protocol_version',
}
ERRORS = set('wrong_site wrong_san unsafe_dns old_tls wrong_route canonical_or_indexing '
             'unsafe_issuer_or_serial unknown_key_type unsafe_debug_environment untrusted_tls '
             'http_not_200 unexpected_cache response_too_large certificate_invalid '
             'connection_failure connection_timeout connection_refused address_resolution_failure '
             'tls_timeout tls_failure tls_connection_lost http_timeout http_failure http_connection_lost '
             'site_or_tls_failure dns_failure'.split()) | set(TLS_ERRORS.values())

def public_error(code):
    return code in ERRORS or re.fullmatch(r'http_status_[1-5][0-9]{2}|certificate_invalid_[0-9]{1,3}', code)

def https_probe():
    try:
        return {'cert': sample()}, False
    except Guard as error:
        code = str(error)
        require(public_error(code), 'invalid_error')
        return {'cert': code}, code in ('connection_timeout', 'tls_timeout', 'http_timeout')

def dns_probe():
    try:
        dns = dns_sample()
    except subprocess.TimeoutExpired:
        return {'dns': 'dns_failure'}, True
    result = {'dns': dns}
    if dns.get('caa') == 'timeout':
        if confirm_empty_caa():
            dns['caa'] = None
            result['caa_fallback'] = 'empty_confirmed'
        else:
            result['caa_fallback'] = 'unconfirmed'
    # Keep an observed wrong route or resolver failure even if another
    # record type timed out during the same DNS observation.
    retry = ('timeout' in dns.values() and 'failure' not in dns.values()
             and ('route' not in dns or dns['route'] == 'timeout'))
    return result, retry

def observation():
    x = {'epoch': int(time.time())}
    for name, probe in [('https', https_probe), ('dns', dns_probe)]:
        fields, timed_out = probe()
        for attempt, delay in enumerate(TIMEOUT_RETRY_DELAYS, start=2):
            if not timed_out:
                break
            time.sleep(delay)
            fields, timed_out = probe()
            x.setdefault('attempts', {})[name] = attempt
        x.update(fields)
    return x

def check_dns(rows, a, dns):
    if isinstance(dns,str):
        require(dns in ('dns_failure','wrong_route'),'invalid_error')
        a['alerts'].append(dns)
        return
    fields = {'delegation','txt','caa'}
    require(set(dns) in (fields, fields | {'route'}) and all(
        v in (None,'timeout','failure') or re.fullmatch('[a-f0-9]{64}',v)
        for v in dns.values()), 'invalid_dns')
    errors = ['dns_'+k+'_'+v for k,v in sorted(dns.items()) if v in ('timeout','failure')]
    if 'route' in dns and dns['route'] not in ('timeout','failure'):
        errors.append('wrong_route' if dns['route'] else 'missing_route')
    if errors:
        a['partial_dns'] = dns
        a['alerts'].extend(errors)
        if rows and 'partial_dns' in rows[-1] and rows[-1]['partial_dns']!=dns:
            a['alerts'].append('dns_records_changed')
        return
    baseline = next((r['dns'] for r in rows if r['ok'] and 'dns' in r),None)
    previous = next((r['dns'] for r in reversed(rows) if 'dns' in r),None)
    if baseline is None and previous is not None and dns!=previous:
        a['alerts'].append('dns_records_changed')
    if baseline is not None and dns!=baseline:
        a['alerts'].append('dns_changed_since_baseline')
    if rows and ('dns' not in rows[-1] or (previous!=dns and dns==baseline)):
        a['alerts'].append('dns_recovered')
    a['dns'] = dns

# These events are significant even when another fault persists.
def one_time(alert):
    return alert.startswith(('review_', 'expiry_within_')) or alert in {
        'observation_gap','recovered_after_error','dns_recovered','dns_records_changed',
        'verify_first_certificate','validity_restored',
    }

def condition(row):
    return ([x for x in row['alerts'] if not one_time(x)], row.get('dns'),
            row.get('partial_dns'), row.get('cert',{}).get('sha256'))

def result(rows, x, run):
    t, cert, dns = x['epoch'], x['cert'], x['dns']
    require(type(t)==int and -30<=time.time()-t<3600,'stale_sample')
    if isinstance(cert,str):
        require(public_error(cert),'invalid_error')
        a = dict(ok=False,event='failure',alerts=[cert])
    else:
        a = assess(rows,cert,t)
        a['checks'] = ['trusted_tls','exact_san','http_200','expected_site','no_store','canonical','noindex']
    check_dns(rows,a,dns)
    if 'attempts' in x:
        attempts = x['attempts']
        require(isinstance(attempts, dict) and attempts and set(attempts) <= {'https','dns'}
                and all(type(n) is int and 2 <= n <= 1+len(TIMEOUT_RETRY_DELAYS)
                        for n in attempts.values()), 'invalid_attempts')
        a['attempts'] = attempts
    if 'caa_fallback' in x:
        require(isinstance(dns,dict) and (x['caa_fallback'],dns['caa']) in
                (('empty_confirmed',None),('unconfirmed','timeout')), 'invalid_fallback')
        a['caa_fallback'] = x['caa_fallback']
    if a['event']=='baseline':
        a['alerts'].append('verify_first_certificate')
    if rows and t-rows[-1]['epoch']>26*3600 and 'observation_gap' not in a['alerts']:
        a['alerts'].append('observation_gap')
    previous = rows[-1] if rows else {}
    if (a['ok'] and 'shorter_validity_variant' in previous.get('alerts',[])
            and 'shorter_validity_variant' not in a['alerts']):
        a['alerts'].append('validity_restored')
    if a['alerts'] and (not previous.get('notice_run') or any(map(one_time,a['alerts']))
                        or condition(previous)!=condition(a)):
        a['notice_run'] = run
    elif previous.get('notice_run'):
        # Retry the latest event until the issue job finds its saved mention.
        a['notice_run'] = previous['notice_run']
    a.update(epoch=t,utc=utc(t),run=run)
    return a

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        raise Guard('redirect')

def api(path,method='GET',body=None):
    req = urllib.request.Request('https://api.github.com/repos/'+REPO+path,method=method,
        data=None if body is None else encode(body),
        headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],
                 'Accept':'application/vnd.github+json','Content-Type':'application/json'})
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=15) as r:
        return json.load(r)

def output(key,value):
    require(re.fullmatch(r'[A-Za-z0-9_+/=,.-]+',value),'bad_output')
    with open(os.environ['GITHUB_OUTPUT'],'a') as f:
        print(key+'='+value,file=f)

def b64(data):
    return base64.b64encode(data).decode('ascii')

def publish(run):
    path = '/contents/evidence.jsonl'
    old = api(path+'?ref=main')
    require(old['encoding']=='base64' and old['type']=='file','history_unavailable')
    data = base64.b64decode(old['content'])
    rows = [json.loads(s) for s in data.splitlines() if s.strip()]
    require(not rows or rows[-1]['run']!=run,'duplicate')
    a = result(rows,json.loads(base64.b64decode(os.environ['OBS'],validate=True)),run)
    require(not rows or rows[-1]['epoch']<=a['epoch'],'stale_run')
    data = data.rstrip()+ (b'\n' if rows else b'') + encode(a) + b'\n'
    require(len(data)<990000,'archive_needed')
    saved = api(path,'PUT',{'branch':'main','message':'Record public HTTPS check',
                           'sha':old['sha'],'content':b64(data)})
    sha = saved['commit']['sha']
    require(re.fullmatch('[a-f0-9]{40}',sha),'invalid_commit')
    print(encode(a).decode())
    output('commit',sha)
    with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:
        print('HTTPS checks '+('passed' if a['ok'] else '**failed**')+'.',file=f)
        print('DNS checks '+('completed' if 'dns' in a else '**failed**')+'.',file=f)
        for probe, count in a.get('attempts', {}).items():
            print(f'{probe.upper()} took {count} attempts after a timeout.', file=f)
        if 'caa_fallback' in a:
            print('After a CAA timeout, HTTPS resolver corroboration was `'+a['caa_fallback']+'`.',file=f)
        if a['alerts']:
            print('Observed '+', '.join('`'+x+'`' for x in a['alerts'])+'.',file=f)
        print('[Daily evidence](https://github.com/'+REPO+'/blob/'+sha+'/evidence.jsonl)',file=f)
    if 'notice_run' in a:
        notice = a if a['notice_run']==run else next(r for r in reversed(rows) if r['run']==a['notice_run'])
        output('alerts',','.join(notice['alerts']))
        output('notice_run',notice['run'])
    if not a['ok'] or 'dns' not in a:
        output('failed','true')

def bot(item):
    user = item.get('user') or {}
    return user.get('type')=='Bot' and user.get('login')=='github-actions[bot]'

def monitor_issues(title):
    page = 1
    while True:
        items = api('/issues?state=all&creator=github-actions%5Bbot%5D&per_page=100&page='+str(page))
        for issue in items:
            if issue['title']==title and 'pull_request' not in issue and bot(issue):
                yield issue
        if len(items)<100:
            return
        page += 1

def delivered(issue, prefix, link):
    def matches(item):
        body = item.get('body') or ''
        return bot(item) and body.startswith(prefix) and body.endswith(link)
    if matches(issue):
        return True
    path = '/issues/'+str(int(issue['number']))+'/comments?per_page=100&page='
    for page in range((issue['comments']+99)//100, 0, -1):
        if any(matches(c) for c in api(path+str(page))):
            return True
    return False

def notify(run):
    title = 'Public HTTPS monitoring'
    alerts = os.getenv('ALERTS','')
    commit = os.getenv('COMMIT','')
    origin = run
    prefix = None
    if os.getenv('MODE')=='preflight':
        text = 'Setup test. Please confirm receipt in your notifications. No site check ran.'
    elif not alerts or not commit:
        text = 'The monitoring job failed. Check the run and retry.'
    else:
        origin = os.environ['NOTICE_RUN']
        require(re.fullmatch('[a-z0-9_,]+',alerts) and re.fullmatch('[a-f0-9]{40}',commit)
                and re.fullmatch('[0-9]+/attempts/[0-9]+',origin),'bad_alert')
        text = alerts.replace('_',' ').replace(',',', ') + '. '
        prefix = '@'+OWNER+' '+text
        text += '[Evidence](https://github.com/'+REPO+'/blob/'+commit+'/evidence.jsonl). '
        text += 'Please review the evidence. Confirm natural renewal independently and approve any cleanup first.'
    link = ' [Run](https://github.com/'+REPO+'/actions/runs/'+origin+').'
    body = '@'+OWNER+' '+text+link
    current = None
    for issue in monitor_issues(title):
        if prefix and delivered(issue,prefix,link):
            print('GitHub already saved this mention. See the daily evidence for current site health.')
            return
        if current is None and issue['state']=='open':
            current = issue
    if current:
        sent = api('/issues/'+str(int(current['number']))+'/comments','POST',{'body':body})
    else:
        sent = api('/issues','POST',{'title':title,'body':body})
    require(sent['body']==body,'mention_not_saved')
    print(sent['html_url'])
    if os.getenv('FAILED')=='true':
        output('failed','true')

def main():
    require(os.environ['GITHUB_REPOSITORY']==REPO and os.environ['GITHUB_REF']=='refs/heads/main'
            and os.environ['GITHUB_EVENT_NAME'] in ('schedule','workflow_dispatch')
            and (os.environ['GITHUB_EVENT_NAME']=='schedule' or os.environ['GITHUB_ACTOR']==OWNER),'unexpected_context')
    run = str(int(os.environ['GITHUB_RUN_ID']))+'/attempts/'+str(int(os.environ['GITHUB_RUN_ATTEMPT']))
    if sys.argv[1]=='observe':
        require('GH_TOKEN' not in os.environ,'unexpected_token')
        output('obs',b64(encode(observation())))
    else:
        meta = api('')
        require(meta['full_name']==REPO and meta['visibility']=='public' and
                meta['default_branch']=='main','wrong_repository')
        {'publish':publish,'notify':notify}[sys.argv[1]](run)

if __name__=='__main__':
    try:
        main()
    except Exception as e:
        sys.exit('Monitoring step failed ('+type(e).__name__+').')
