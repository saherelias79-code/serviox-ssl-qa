"""Check one fixed public test site. Never print page contents or DNS values."""
import base64
import urllib.request
import hashlib, http.client, ipaddress, json, math, os, re, socket, ssl, subprocess, sys, time
from datetime import datetime, timezone
from html.parser import HTMLParser

DAY = 86400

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
    for ip in ips[:4]:
        try: return socket.create_connection((ip,443),timeout,source)
        except OSError: pass
    raise OSError()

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
    try:
        conn.connect()
        cert=certificate(conn.sock,HOST)
        require(cert['tls'] in ('TLSv1.2','TLSv1.3'),'old_tls')
        conn.request('GET','/',headers={'User-Agent':'QA-Certificate-Observer/1'})
        r=conn.getresponse()
        require(r.status==200,'http_not_200')
        require('no-store' in (r.getheader('cache-control') or '').lower(),'unexpected_cache')
        raw=r.read(6*1024*1024+1)
        require(len(raw)<=6*1024*1024,'response_too_large')
        public_body(raw.decode('utf-8'))
        return cert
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
  catch(e){ if (["ENODATA","ENOTFOUND"].includes(e.code)) return []; throw e; }
}
(async () => {
  const [route, delegation, caa] = await Promise.all([
    query(host,"resolveCname"), query(challenge,"resolveCname"),
    query(host.split(".").slice(1).join("."),"resolveCaa")]);
  const txt = delegation.length ? [] : await query(challenge,"resolveTxt");
  console.log(JSON.stringify({route, delegation, caa, txt:txt.map(row => row.join(""))}));
})().catch(() => process.exit(1));
"""

def dns_sample():
    raw = subprocess.check_output(['node','-e',DNS_JS,HOST], timeout=14,
                                  stderr=subprocess.DEVNULL, env={'PATH':os.environ['PATH']})
    records = json.loads(raw)
    route = records.pop('route')
    require(len(route)==1 and digest(route[0].lower().rstrip('.').encode())==EXPECTED_ROUTE,'wrong_route')
    records['delegation'] = [x.lower().rstrip('.') for x in records['delegation']]
    return {k:digest(encode(sorted(v,key=encode))) if v else None for k,v in records.items()}

ERRORS = set('wrong_site wrong_san unsafe_dns old_tls wrong_route canonical_or_indexing '
             'unsafe_issuer_or_serial unknown_key_type unsafe_debug_environment untrusted_tls '
             'http_not_200 unexpected_cache response_too_large certificate_invalid '
             'site_or_tls_failure dns_failure'.split())

def observation():
    x = {'epoch':int(time.time())}
    for name, fn in [('cert', sample), ('dns',dns_sample)]:
        try:
            x[name] = fn()
        except ssl.SSLCertVerificationError:
            x[name] = 'certificate_invalid'
        except Exception as e:
            # Never surface exception data from external services.
            x[name] = str(e) if isinstance(e,Guard) and str(e) in ERRORS else (
                'dns_failure' if name=='dns' else 'site_or_tls_failure')
    return x

def result(rows, x, run):
    t, cert, dns = x['epoch'], x['cert'], x['dns']
    require(type(t)==int and -30<=time.time()-t<3600,'stale_sample')
    if isinstance(cert,str):
        require(cert in ERRORS,'invalid_error')
        a = dict(ok=False,event='failure',alerts=[cert])
    else:
        a = assess(rows,cert,t)
        a['checks'] = ['trusted_tls','exact_san','http_200','expected_site','no_store','canonical','noindex']
    if isinstance(dns,str):
        require(dns in ERRORS,'invalid_error')
        a['alerts'].append(dns)
    else:
        require(set(dns)=={'delegation','txt','caa'} and all(
            v is None or re.fullmatch('[a-f0-9]{64}',v) for v in dns.values()),'invalid_dns')
        first = next((r['dns'] for r in rows if 'dns' in r),None)
        if first and dns!=first:
            a['alerts'].append('dns_changed_since_baseline')
        elif rows and rows[-1].get('dns')!=dns:
            a['alerts'].append('dns_recovered')
        a['dns'] = dns
    if a['event']=='baseline':
        a['alerts'].append('verify_first_certificate')
    if rows and t-rows[-1]['epoch']>26*3600 and 'observation_gap' not in a['alerts']:
        a['alerts'].append('observation_gap')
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
    if a['alerts']:
        output('alerts',','.join(a['alerts']))
    if not a['ok'] or 'dns' not in a:
        output('failed','true')

def notify(run):
    title = 'Public HTTPS monitoring'
    alerts = os.getenv('ALERTS','')
    commit = os.getenv('COMMIT','')
    if os.getenv('MODE')=='preflight':
        text = 'Setup test. Please confirm receipt in your notifications. No site check ran.'
    elif not alerts or not commit:
        text = 'The monitoring job failed. Check the run and retry.'
    else:
        require(re.fullmatch('[a-z0-9_,]+',alerts) and re.fullmatch('[a-f0-9]{40}',commit),'bad_alert')
        text = alerts.replace('_',' ').replace(',',', ') + '. '
        text += '[Evidence](https://github.com/'+REPO+'/blob/'+commit+'/evidence.jsonl). '
        text += 'Please review the evidence. Confirm natural renewal independently and approve any cleanup first.'
    body = '@'+OWNER+' '+text+' [Run](https://github.com/'+REPO+'/actions/runs/'+run+').'
    issues = api('/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100')
    current = next((i for i in issues if i['title']==title and 'pull_request' not in i
        and i['user']['type']=='Bot' and i['user']['login']=='github-actions[bot]'),None)
    if current:
        sent = api('/issues/'+str(int(current['number']))+'/comments','POST',{'body':body})
    else:
        sent = api('/issues','POST',{'title':title,'body':body})
    require(sent['body']==body,'mention_not_saved')
    print(sent['html_url'])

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
