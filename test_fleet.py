import contextlib, io, sqlite3, tempfile, subprocess, sys
from pathlib import Path
from unittest.mock import patch
from argparse import Namespace
import check_xray as x

schema = """
CREATE TABLE nodes(id,name,address,enable);
CREATE TABLE clients(id,email,enable,total_gb,expiry_time);
CREATE TABLE inbounds(id,tag,protocol,port,enable,node_id,expiry_time,total,up,down);
CREATE TABLE client_inbounds(inbound_id,client_id);
CREATE TABLE client_traffics(email,enable,expiry_time,total,up,down);
INSERT INTO clients VALUES(1,'alice',1,0,0),(2,'bob',1,0,0),(3,'carol',1,0,0),
 (4,'depleted',1,50,0),(5,'expired',1,0,100),(6,'disabled',0,0,0);
INSERT INTO client_traffics VALUES('depleted',0,0,50,40,10);
"""
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    for n in range(4):
        db = sqlite3.connect(root / str(n))
        db.executescript(schema)
        if n == 0:
            for i in range(1,4):
                db.execute("INSERT INTO nodes VALUES(?,?,?,1)", (i,'test'+str(i),'host'+str(i)))
                db.execute("INSERT INTO inbounds VALUES(?,?,'vless',443,1,?,0,0,0,0)",(i,'master'+str(i),i))
                db.execute("INSERT INTO client_inbounds SELECT ?,id FROM clients",(i,))
        else:
            db.execute("INSERT INTO inbounds VALUES(1,'local','vless',443,1,NULL,0,0,0,0)")
            db.execute("INSERT INTO client_inbounds SELECT 1,id FROM clients")
            if n==1:
                db.execute("DELETE FROM clients WHERE id=1")
                db.execute("DELETE FROM client_inbounds WHERE client_id=2")
            if n==2:
                db.execute("UPDATE clients SET enable=0 WHERE id=2")
        db.commit()
        db.close()
    args = Namespace(db=str(root/'0'),docker=None,postgres=False,ssh=[],tag=None,
                     node_docker=None,node_postgres=False,node_db='NODE_PATH',
                     node_bin_dir=None,node_port=62789,ssh_user=None,timeout=10,list_nodes=False)
    real = subprocess.run
    offline = False
    def ssh(cmd, input, **kwargs):
        n = cmd[-2][-1]
        if offline and n=='2':
            return subprocess.CompletedProcess(cmd,255,b'',b'connection refused')
        source = input.decode().replace("'NODE_PATH'",repr(str(root/n)))
        live = {'1':[], '2':['alice','carol'], '3':['alice','bob','carol']}[n]
        source = source.replace('    result = snapshot(', '    setup=lambda a: []\n    live=lambda *args: '+repr(live)+'\n    result = snapshot(')
        return real([sys.executable,'-'],input=source.encode(),**kwargs)
    with patch.object(x.subprocess,'run',ssh):
        for offline in [False,True]:
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                assert x.master(args)==(2 if offline else 1)
            s=out.getvalue()
            print(s)
            assert 'DB_MISSING + XRAY_MISSING "alice"' in s
            assert 'LINK_MISSING + XRAY_MISSING "bob"' in s
            assert 'XRAY_MISSING "carol"' in s
            assert ('CLIENT_DISABLED' in s) == (not offline)
            assert ('connection refused' in s) == offline
            assert 'Node 3' in s and 'expected=3' in s and 'depleted' not in s
print('Three-node tests passed')
