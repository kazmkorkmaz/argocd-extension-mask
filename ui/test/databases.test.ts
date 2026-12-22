import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import { findSecrets } from '../src/detect';

const mask = (key: string, value: string) => findSecrets(key, value).reduceRight((t, s) => t.slice(0, s.start) + '***' + t.slice(s.end), value);

// key, value, and the exact text expected on screen.
type Case = [string, string, string];
const check = (cases: Case[]) => {
  const wrong = cases.map(([k, v, want]) => ({ v, want, got: mask(k, v) })).filter((c) => c.got !== c.want);
  assert.deepEqual(wrong, []);
};

test('Oracle', () =>
  check([
    ['ORACLE_PWD', 'tiger', '***'],
    ['SYSPW', 'tiger', '***'],
    ['URL', 'jdbc:oracle:thin:scott/tiger@//db:1521/ORCL', 'jdbc:oracle:thin:scott/***@//db:1521/ORCL'],
    ['URL', 'jdbc:oracle:thin:scott/tiger@db:1521:ORCL', 'jdbc:oracle:thin:scott/***@db:1521:ORCL'],
    ['URL', 'jdbc:oracle:thin:scott/ti/g@er@db:1521:ORCL', 'jdbc:oracle:thin:scott/***@db:1521:ORCL'],
    ['URL', 'jdbc:oracle:thin:@//db:1521/ORCL', 'jdbc:oracle:thin:@//db:1521/ORCL'],
    ['URL', 'jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(HOST=db)(PORT=1521))(CONNECT_DATA=(SID=X)))', 'jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(HOST=db)(PORT=1521))(CONNECT_DATA=(SID=X)))'],
    ['URL', 'oracle+cx_oracle://scott:tiger@db:1521/?service_name=X', 'oracle+cx_oracle://scott:***@db:1521/?service_name=X'],
    ['x', 'scott/tiger@db.example.com:1521/ORCL', 'scott/***@db.example.com:1521/ORCL'],
    ['ORACLE_DSN', 'scott/tiger@ORCL', 'scott/***@ORCL'],
    ['app.yaml', 'db:\n  dsn: scott/tiger@ORCL\n  pool: 5', 'db:\n  dsn: scott/***@ORCL\n  pool: 5'],
    ['run.sh', 'sqlplus -s scott/tiger@ORCL @run.sql', 'sqlplus -s scott/***@ORCL @run.sql'],
    ['run.sh', 'sqlplus -s "sys/tiger@ORCL as sysdba"', 'sqlplus -s "sys/***@ORCL as sysdba"'],
    ['run.sh', 'expdp system/tiger schemas=HR', 'expdp system/*** schemas=HR'],
    ['a.sql', 'CONNECT scott/tiger@ORCL', 'CONNECT scott/***@ORCL'],
    ['a.sql', 'CREATE USER app IDENTIFIED BY tiger QUOTA 1M ON users;', 'CREATE USER app IDENTIFIED BY *** QUOTA 1M ON users;'],
    ['a.sql', 'alter user app identified by "Ti ger;1";', 'alter user app identified by "***";'],
    ['a.sql', "alter user app identified by values 'S:ABC;T:DEF';", "alter user app identified by values '***';"],
    ['C', 'Data Source=ORCL;User Id=scott;Password=tiger;', 'Data Source=ORCL;User Id=scott;Password=***;'],
    ['C', 'User Id=scott;Password=tiger;Data Source=(DESCRIPTION=(ADDRESS=(HOST=db)))', 'User Id=scott;Password=***;Data Source=(DESCRIPTION=(ADDRESS=(HOST=db)))'],
  ]));

test('SQL Server', () =>
  check([
    ['MSSQL_SA_PASSWORD', 'P@ss;w=rd&1', '***'],
    ['C', 'Server=tcp:db,1433;User ID=sa;Password=P@ss&w=rd\'1!;Encrypt=True', 'Server=tcp:db,1433;User ID=sa;Password=***;Encrypt=True'],
    ['C', 'Server=db;UID=sa;PWD=P@ss w0rd', 'Server=db;UID=sa;PWD=***'],
    ['C', 'Driver={ODBC Driver 18 for SQL Server};Server=db;Uid=sa;Pwd={a;b}}c};Encrypt=yes', 'Driver={ODBC Driver 18 for SQL Server};Server=db;Uid=sa;Pwd={***};Encrypt=yes'],
    ['C', 'Server=db;User ID=sa;Password="a;""b";Encrypt=True', 'Server=db;User ID=sa;Password="***";Encrypt=True'],
    ['C', "Server=db;User ID=sa;Password='a;b';Encrypt=True", "Server=db;User ID=sa;Password='***';Encrypt=True"],
    ['C', 'jdbc:sqlserver://db:1433;databaseName=x;user=sa;password=P@ss1;encrypt=true', 'jdbc:sqlserver://db:1433;databaseName=x;user=sa;password=***;encrypt=true'],
    ['C', 'sqlserver://sa:P@ss1@db:1433?database=x', 'sqlserver://sa:***@db:1433?database=x'],
    ['C', 'mssql+pyodbc:///?odbc_connect=DRIVER%3Dx%3BUID%3Dsa%3BPWD%3DP%40ss1%3BEncrypt%3Dyes', 'mssql+pyodbc:///?odbc_connect=DRIVER%3Dx%3BUID%3Dsa%3BPWD%3D***%3BEncrypt%3Dyes'],
    ['appsettings.json', '{"ConnectionStrings":{"Default":"Server=db;User Id=sa;Password=P@ss\'1"},"Port":1}', '{"ConnectionStrings":{"Default":"Server=db;User Id=sa;Password=***"},"Port":1}'],
    ['web.config', '<add name="D" connectionString="Server=db;Password=a&amp;b;Encrypt=true" />', '<add name="D" connectionString="Server=db;Password=***;Encrypt=true" />'],
    ['run.sh', 'sqlcmd -S db -U sa -P P@ss1 -Q "select 1"', 'sqlcmd -S db -U sa -P *** -Q "select 1"'],
    ['run.sh', "/opt/mssql-tools/bin/sqlcmd -S db -U sa -P 'P@ s1' -C", "/opt/mssql-tools/bin/sqlcmd -S db -U sa -P '***' -C"],
    ['run.yaml', 'command: ["sqlcmd","-U","sa","-P","P@ss1","-C"]', 'command: ["sqlcmd","-U","sa","-P","***","-C"]'],
    ['a.sql', "CREATE LOGIN app WITH PASSWORD = 'P@ss''1', CHECK_POLICY = OFF;", "CREATE LOGIN app WITH PASSWORD = '***', CHECK_POLICY = OFF;"],
    ['a.sql', "ALTER LOGIN app WITH PASSWORD=N'P@ss1';", "ALTER LOGIN app WITH PASSWORD=N'***';"],
  ]));

test('PostgreSQL', () =>
  check([
    ['PGPASSWORD', 'x1', '***'],
    ['POSTGRES_PASSWORD', 'x1', '***'],
    ['URL', 'postgresql://app:p@s:s/w#1@db:5432/app', 'postgresql://app:***@db:5432/app'],
    ['URL', 'postgres://app:123/x@db/app', 'postgres://app:***@db/app'],
    ['URL', 'jdbc:postgresql://db:5432/app?user=app&password=x1&ssl=true', 'jdbc:postgresql://db:5432/app?user=app&password=***&ssl=true'],
    ['DSN', 'host=db port=5432 user=app password=x&1 dbname=app', 'host=db port=5432 user=app password=*** dbname=app'],
    ['DSN', "host=db password='x \\'1' dbname=app", "host=db password='***' dbname=app"],
    ['C', 'Host=db;Username=app;Password=x1;Database=app', 'Host=db;Username=app;Password=***;Database=app'],
    ['.pgpass', 'db:5432:app:app:x1', '***'],
    ['passfile', '# host\ndb:5432:app:app:x1:y\n*:*:*:postgres:x2', '# host\ndb:5432:app:app:***\n*:*:*:postgres:***'],
    ['userlist.txt', '"app" "x1"\n"admin" "md5' + 'a'.repeat(32) + '"', '"app" "***"\n"admin" "***"'],
    ['init.sql', "CREATE ROLE app WITH LOGIN PASSWORD 'x''1' CREATEDB;", "CREATE ROLE app WITH LOGIN PASSWORD '***' CREATEDB;"],
    ['init.sql', "ALTER USER app WITH ENCRYPTED PASSWORD 'SCRAM-SHA-256$4096:a=$b=:c=';", "ALTER USER app WITH ENCRYPTED PASSWORD '***';"],
    ['run.sh', 'PGPASSWORD=x1 psql -h db -U app', 'PGPASSWORD=***'],
    ['pg_hba.conf', 'host all all 0.0.0.0/0 scram-sha-256\nhost all all ::1/128 md5', 'host all all 0.0.0.0/0 scram-sha-256\nhost all all ::1/128 md5'],
    ['postgresql.conf', "password_encryption = 'scram-sha-256'\nport = 5432", "password_encryption = 'scram-sha-256'\nport = 5432"],
  ]));

test('look-alikes stay readable', () =>
  check(
    (
      [
        ['IMAGE', 'ghcr.io/org/app@sha256:0123456789abcdef'],
        ['PKG', '@scope/pkg@1.2.3'],
        ['MAIL', 'team/ops@example.com'],
        ['TIME', '2026-12-22 10:20:30'],
        ['a.sql', 'SELECT password FROM users WHERE id = 1;'],
        ['a.sql', 'GRANT CONNECT ON DATABASE app TO app;'],
        ['nginx.conf', 'proxy_connect_timeout 5s;\nlocation /a/b { }'],
        ['cors', 'http://localhost:3000,http://a.example.com:8080'],
      ] as [string, string][]
    ).map(([k, v]) => [k, v, v]),
  ));
