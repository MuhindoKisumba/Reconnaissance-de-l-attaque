from flask import Flask, jsonify
import psycopg2
import requests
from collections import defaultdict

app = Flask(__name__)

DB_CONFIG = {
    "dbname": "siem_ultra",
    "user": "postgres",
    "password": "password",
    "host": "localhost"
}

TARGET_LAT = -1.67
TARGET_LNG = 29.23


def connect():
    return psycopg2.connect(**DB_CONFIG)


def geoip(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
        d = r.json()
        return d.get("lat"), d.get("lon"), d.get("country")
    except:
        return None, None, None


@app.route("/attacks")
def attacks():
    conn = connect()
    cur = conn.cursor()

    cur.execute("""
        SELECT source_ip
        FROM logs
        WHERE timestamp > NOW() - INTERVAL '1 minute'
    """)

    rows = cur.fetchall()
    cur.close()
    conn.close()

    result = []

    for r in rows:
        ip = r[0]
        lat, lng, country = geoip(ip)

        if lat and lng:
            result.append({
                "srcLat": lat,
                "srcLng": lng,
                "dstLat": TARGET_LAT,
                "dstLng": TARGET_LNG,
                "country": country,
                "ip": ip
            })

    return jsonify(result)


@app.route("/alerts")
def alerts():
    conn = connect()
    cur = conn.cursor()

    cur.execute("""
        SELECT description
        FROM alerts
        ORDER BY timestamp DESC
        LIMIT 20
    """)

    rows = cur.fetchall()

    cur.close()
    conn.close()

    return jsonify([{"description": r[0]} for r in rows])


@app.route("/recon")
def recon():

    conn = connect()
    cur = conn.cursor()

    cur.execute("""
        SELECT source_ip, destination_ip, protocol
        FROM logs
        WHERE timestamp > NOW() - INTERVAL '10 minutes'
    """)

    rows = cur.fetchall()

    cur.close()
    conn.close()

    scans = defaultdict(list)

    for row in rows:
        scans[row[0]].append((row[1], row[2]))

    result = []

    for ip, activity in scans.items():

        targets = len(set([a[0] for a in activity]))
        ports = len(set([a[1] for a in activity]))

        risk = 0

        if targets > 10:
            risk += 40

        if ports > 8:
            risk += 35

        if len(activity) > 25:
            risk += 25

        if risk >= 70:
            result.append({
                "ip": ip,
                "risk": risk,
                "type": "RECON_SCAN"
            })

    return jsonify(result)


app.run(host="0.0.0.0", port=5000)
