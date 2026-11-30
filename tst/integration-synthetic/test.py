import base64
import http.client
import os
import subprocess
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

PASSWORD = 'test-only'
AUTH = 'Basic ' + base64.b64encode(('root:' + PASSWORD).encode()).decode()
LOG = open('divinus.log', 'wb')
p = subprocess.Popen(['./divinus'], env={**os.environ, 'DIVINUS_TEST_VIDEO': '1'}, stdout=LOG, stderr=subprocess.STDOUT)

def soap(action, auth=AUTH, token=None):
    body = ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><s:Body>'
            f'<trt:{action}>' + (f'<trt:ProfileToken>{token}</trt:ProfileToken>' if token else '') +
            f'</trt:{action}></s:Body></s:Envelope>')
    conn = http.client.HTTPConnection('127.0.0.1', 18080, timeout=3)
    headers = {'Content-Type': 'application/soap+xml'}
    if auth: headers['Authorization'] = auth
    try:
        conn.request('POST', '/onvif/media_service', body, headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()

try:
    for _ in range(100):
        if p.poll() is not None: raise RuntimeError('Divinus exited')
        try:
            status, _ = soap('GetProfiles', None)
            break
        except OSError:
            time.sleep(.1)
    else: raise RuntimeError('HTTP startup timeout')
    assert status == 401, status
    assert soap('GetProfiles', 'Basic invalid')[0] == 401
    status, data = soap('GetProfiles')
    assert status == 200, (status, data)
    root = ET.fromstring(data)
    profiles = [e for e in root.iter() if e.tag.split('}')[-1] == 'Profiles']
    assert profiles and profiles[0].get('token'), data
    token = profiles[0].get('token')
    status, data = soap('GetStreamUri', token=token)
    assert status == 200, (status, data)
    root = ET.fromstring(data)
    uri = next(e.text for e in root.iter() if e.tag.split('}')[-1] == 'Uri')
    parsed = urllib.parse.urlsplit(uri)
    assert parsed.scheme == 'rtsp' and parsed.hostname == '127.0.0.1' and parsed.port == 18554 and not parsed.username, uri
    url = urllib.parse.urlunsplit((parsed.scheme, 'root:' + PASSWORD + '@' + parsed.netloc, parsed.path, parsed.query, parsed.fragment))
    result = subprocess.run(['ffmpeg', '-hide_banner', '-loglevel', 'warning', '-rtsp_transport', 'tcp', '-i', url, '-t', '3', '-an', '-c:v', 'rawvideo', '-pix_fmt', 'gray', '-f', 'framemd5', 'frames.md5'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    hashes = [line.split(',')[-1].strip() for line in Path('frames.md5').read_text().splitlines() if line and not line.startswith('#')]
    assert len(hashes) >= 10 and len(set(hashes)) >= 3, (len(hashes), len(set(hashes)))
    LOG.flush()
    assert 'synthetic TEST video enabled' in Path('divinus.log').read_text(errors='replace')
    print(f'PASS: authenticated ONVIF profile {token}, URI {uri}, {len(hashes)} decoded frames ({len(set(hashes))} distinct)')
finally:
    p.terminate()
    try: p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    LOG.close()
    if p.returncode and p.returncode not in (-15,):
        print(Path('divinus.log').read_text(errors='replace'))
