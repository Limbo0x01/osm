---
name: open-databases
description: "Databases, queues and container APIs without a password: Redis, MongoDB, Elasticsearch, MySQL, Kafka, MQTT, Docker, etcd, Consul. Use when 2375, 2379, 5000, 6379, 9200, 11211, 27017 or similar is open."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Open databases, queues and container APIs

These were built for trusted networks and often start without a login. One harmless question shows whether data comes out. Some greet
everybody and still protect the data, so the greeting is never the proof.

Check (H = host; names and counts only)
- Redis: printf 'INFO server\r\nDBSIZE\r\nQUIT\r\n' | nc -w3 H 6379
  Open = redis_version and a number. Closed = -NOAUTH, -DENIED, -NOPERM.
- MongoDB: nmap -sT -Pn -p27017 --script mongodb-databases H
  or mongosh "mongodb://H/?directConnection=true" --quiet --eval 'db.adminCommand({listDatabases:1,nameOnly:true})'
  Open = database names. Version and hello answer without a login everywhere.
- Elasticsearch, OpenSearch: curl -s 'http://H:9200/_cat/indices?h=index,docs.count'     401 = closed
- CouchDB: curl -s http://H:5984/_all_dbs     the Welcome at / is always public
- Memcached: printf 'stats\r\nquit\r\n' | nc -w3 H 11211     look at curr_items
- InfluxDB 1: curl -s 'http://H:8086/query?q=SHOW+DATABASES'     ClickHouse: curl -s 'http://H:8123/?query=SHOW+DATABASES'
- PostgreSQL: psql -w "host=H user=postgres dbname=postgres connect_timeout=5" -c 'select current_user'
- MySQL 3306, MSSQL 1433: nmap -sT -Pn -p PORT --script mysql-empty-password,ms-sql-empty-password H
  These SQL checks are real login attempts: once, and only if the rules allow it.
- MQTT 1883: printf '\x10\x0d\x00\x04MQTT\x04\x02\x00\x3c\x00\x01t' | nc -w3 H 1883 | xxd -p
  20020000 = let in, 20020005 = refused. Then mosquitto_sub -h H -t '#' -v -C 3 -W 10: do topics arrive?
- Kafka: kcat -b H:9092 -L -m 5     topic names. Kafka Connect: curl -s http://H:8083/connectors
- Docker API: curl -s 'http://H:2375/containers/json?limit=1'     an answer means root on that host
- Registry: curl -s 'http://H:5000/v2/_catalog?n=5' then /v2/REPO/tags/list     200 on /v2/ alone is nothing
- etcd: curl -s http://H:2379/v3/kv/range -d '{"key":"AA==","range_end":"AA==","count_only":true}'     a count = open
- Consul: curl -s 'http://H:8500/v1/kv/?keys&separator=/' and /v1/catalog/services
Use https when http fails. Kafka and clusters answer with other addresses: outside the scope they fail, which proves nothing.

If it is open
1. Is it meant to be public: a demo, public images, a public test broker?
2. Whose is it? Names of databases, topics and images tell. Count, don't read. At most one record, and blacked out.
3. Does it lead to commands? Docker API, Kafka Connect, Redis, and Consul with EnableRemoteScriptChecks true in /v1/agent/self can.
   Say so and show the setting. Create no container, connector, key or check.
4. Known holes: MongoDB CVE-2025-14847 leaks memory without a login; fixed in 8.2.3, 8.0.17, 7.0.28, 6.0.27, 5.0.32, 4.4.30.
   Redis CVE-2025-49844 (Lua) lets a logged-in user run code; fixed in 8.2.2, older branches have their own fix. Without a
   password everybody is logged in. Report by version as "likely" (cve-exploits).

Never: KEYS *, MONITOR, FLUSHALL, CONFIG SET, dumps, publishing to a topic, pushing an image, a subscription left running.

Proof
- Command, first lines with values blacked out, number of records, time. Say what kind of data it is and who is hurt.

Do not report
- A banner, a version, a login prompt, an empty database, metrics without secrets.

Fix
- Listen on localhost or a private network, login on, TLS, one account per app with few rights. Then change the secrets that lay there.

## Also: Hadoop, MinIO, RabbitMQ
- Hadoop: curl "http://H:9870/webhdfs/v1/?op=LISTSTATUS&user.name=hdfs" (old: 50070) lists as any user you name. YARN 8088: GET /ws/v1/cluster/info answers =
  anybody can start a job, which is code. Create none.
- MinIO 9000: aws --endpoint-url http://H:9000 s3 ls --no-sign-request. CVE-2023-28432 (cluster set-ups before 2023-03-20) gave out the root password: by version.
- RabbitMQ 15672: guest:guest from outside? /api/overview, /api/queues. Don't read messages: getting one can lose it.
