import json
import secrets
from datetime import datetime, timedelta, timezone


def agent_headers(main, asset='HOST-TEST'):
    with main.db() as conn:
        row = conn.execute('SELECT * FROM agent_identities WHERE asset_id=?', (asset,)).fetchone()
        if not row:
            conn.execute('INSERT INTO agent_identities(agent_id,asset_id,display_name,status,secret_version,enrolled_at,last_seen) VALUES(?,?,?,?,?,?,?)',
                         ('AGT-' + asset, asset, asset, 'ACTIVE', 1, main.utcnow(), main.utcnow()))
            conn.commit()
    return {'X-DPN-Agent-Id':'AGT-' + asset, 'X-DPN-Agent-Key':main.derive_agent_key('AGT-' + asset),
            'X-DPN-Nonce':secrets.token_urlsafe(18)}


def add_asset(main, asset='HOST-TEST', host='test-workstation'):
    with main.db() as conn:
        main.upsert_asset(conn, {'asset_id':asset, 'hostname':host, 'cpu':10, 'memory':20, 'disk':30})
        conn.commit()


def test_topology_for_enrolled_host_includes_maintenance(exec_api):
    client, main, _ = exec_api
    add_asset(main, 'HOST-TEST', 'DPN-118')
    r = client.post('/api/v1/maintenance', json={'target_id':'HOST-TEST', 'title':'Inspect disks'})
    assert r.status_code == 200, r.text
    detail = client.get('/api/v1/topology/projects/DPN-PROJ-0002')
    assert detail.status_code == 200, detail.text
    assert detail.json()['maintenance'][0]['title'] == 'Inspect disks'
    assert 'svc-ecs-core' in detail.json()['blast_radius'][0]['seed_services']


def test_remote_services_start_unlinked(api):
    client, _, _ = api
    services = client.get('/api/v1/services').json()
    remote = [s for s in services if s['service_id'] != 'svc-oc-api']
    assert remote and all(s['status'] == 'AWAITING_LINK' for s in remote)
    assert all(not s['last_heartbeat'] and s['health'] == 0 for s in remote)


def test_project_service_create_persist_and_validate(exec_api):
    client, main, _ = exec_api
    r = client.post('/api/v1/projects', json={'name':'Workshop Monitor'})
    assert r.status_code == 201, r.text
    p = r.json()
    r = client.post('/api/v1/services', json={'project_id':p['project_id'], 'name':'Press Telemetry', 'host':'PRESS-01'})
    assert r.status_code == 201, r.text
    s = r.json()
    assert s['status'] == 'AWAITING_LINK' and not s['last_heartbeat']
    assert client.patch('/api/v1/services/' + s['service_id'], json={'project_id':'missing'}).status_code == 404
    assert client.patch('/api/v1/projects/' + p['project_id'], json={'name':'   '}).status_code == 422
    main.init_db()
    assert client.get('/api/v1/topology/projects/' + p['project_id']).json()['services'][0]['service_id'] == s['service_id']


def test_dependency_cycle_rejected(exec_api):
    client, _, _ = exec_api
    r = client.post('/api/v1/service-dependencies', json={'service_id':'svc-ecs-core','depends_on_service_id':'svc-watchtower'})
    assert r.status_code == 409, r.text
    r = client.post('/api/v1/service-dependencies', json={'service_id':'svc-oc-api','depends_on_service_id':'svc-ecs-core', 'dependency_type':'garbage'})
    assert r.status_code == 422


def test_blast_radius_uses_asset_id_and_hostname(api):
    _, main, _ = api
    add_asset(main)
    with main.db() as conn:
        conn.execute("UPDATE services SET host='HOST-TEST' WHERE service_id='svc-ecs-core'")
        result = main.blast_radius(conn, 'HOST-TEST')
    assert 'svc-ecs-core' in result['seed_services']
    assert result['service_count'] == 5


def test_service_heartbeat_decays_and_project_rolls_up(exec_api):
    client, main, _ = exec_api
    assert client.post('/api/v1/heartbeat',json={'service_id':'svc-ecs-core','health':91}).status_code == 200
    p = client.get('/api/v1/topology/projects/DPN-PROJ-0002').json()['project']
    assert p['status'] == 'ONLINE' and p['health'] == 91
    with main.db() as conn:
        conn.execute('UPDATE services SET last_heartbeat=? WHERE service_id=?',
                     ((datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat(), 'svc-ecs-core'))
        main.sweep_operational_state(conn)
        conn.commit()
    s = next(s for s in client.get('/api/v1/services').json() if s['service_id']=='svc-ecs-core')
    assert s['status'] == 'OFFLINE' and s['health'] == 0


def test_acknowledged_metric_alert_does_not_duplicate_and_recovers(exec_api):
    client, main, _ = exec_api
    add_asset(main)
    with main.db() as conn:
        main.evaluate_rules(conn, {'asset_id':'HOST-TEST', 'cpu':98, 'memory':0,'disk':0})
        a = conn.execute("SELECT * FROM alerts WHERE source='HOST-TEST::RULE-CPU-CRIT'").fetchone()
        conn.commit()
    assert client.post('/api/v1/alerts/' + a['alert_id'] + '/acknowledge').status_code == 200
    with main.db() as conn:
        main.evaluate_rules(conn, {'asset_id':'HOST-TEST','cpu':99,'memory':0,'disk':0})
        assert conn.execute("SELECT COUNT(*) FROM alerts WHERE source='HOST-TEST::RULE-CPU-CRIT'").fetchone()[0] == 1
        main.evaluate_rules(conn, {'asset_id':'HOST-TEST','cpu':10,'memory':0,'disk':0})
        assert conn.execute('SELECT status FROM alerts WHERE alert_id=?',(a['alert_id'],)).fetchone()[0] == 'RESOLVED'


def test_command_poll_claims_once_and_result_is_idempotent(exec_api):
    client, main, _ = exec_api
    add_asset(main)
    headers = agent_headers(main)
    r=client.post('/api/v1/commands', json={'asset_id':'HOST-TEST','action':'PING'})
    assert r.status_code == 200
    cid=r.json()['command_id']
    r=client.get('/api/v1/agents/HOST-TEST/commands', headers=headers)
    assert r.status_code == 200 and r.json()[0]['status'] == 'RUNNING', r.text
    assert client.get('/api/v1/agents/HOST-TEST/commands', headers=agent_headers(main)).json() == []
    path='/api/v1/agents/commands/'+cid+'/complete'
    body={'status':'COMPLETED','result':{'reachable':True}}
    assert client.post(path, json=body,headers=agent_headers(main)).status_code == 200
    assert client.post(path, json=body,headers=agent_headers(main)).status_code == 200
    assert client.post(path, json={'status':'FAILED','result':{'error':'late result'}},headers=agent_headers(main)).status_code == 409
    assert client.post(path, json={'status':'QUEUED','result':{}},headers=agent_headers(main)).status_code == 422


def test_embedded_command_failure_not_reported_completed(api):
    _, main, _ = api
    with main.db() as conn:
        conn.execute("INSERT INTO commands(command_id,asset_id,action,status,requested_by,parameters_json,created_at) VALUES('BAD-LOCAL','DPN-CONTROL-SERVER','NOT_REAL','QUEUED','USR-EXEC-01','{}',?)",(main.utcnow(),))
        main.process_embedded_commands(conn)
        row=conn.execute("SELECT status FROM commands WHERE command_id='BAD-LOCAL'").fetchone()
    assert row['status'] == 'FAILED'


def test_maintenance_invalid_date_is_client_error(exec_api):
    client, _, _ = exec_api
    r=client.post('/api/v1/maintenance',json={'target_id':'DPN-CONTROL-SERVER','starts_at':'tomorrow'})
    assert r.status_code == 422, r.text


def test_overview_has_no_session_hashes(api):
    client, _, _ = api
    r=client.get('/api/v1/overview')
    assert r.status_code == 200
    assert 'token_hash' not in r.text


def test_readiness_reports_unlinked_systems(exec_api):
    client, _, _ = exec_api
    r=client.get('/api/v1/operations/readiness')
    assert r.status_code == 200, r.text
    data=r.json()
    assert data['summary']['warnings'] > 0
    assert any(c['id']=='database' and c['status']=='PASS' for c in data['checks'])
    assert any(c['id']=='integrations' and c['status']=='WARN' for c in data['checks'])
