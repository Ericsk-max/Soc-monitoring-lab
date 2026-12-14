Group 5 SOC project - files to copy
===================================

These are the configuration files and programs that are too long to type. Every
other file is short and is typed in nano as shown in the documentation. The
documentation says when to copy each file. On the VMs this folder is used as $F:

    sudo -i
    export F=/mnt/hgfs/soc/files

Folder        Copy to (on the VM named)                      Used in
------        -------------------------                      -------
infra/        infra: Exim router/transport files, the        Parts 3, 15, 17, 19
              automation handler, queue runner and timer,
              and the LDAP entries (ldap/*.ldif)
lb-db/        lb-db: /etc/haproxy/haproxy.cfg                Part 6
web1-web2/    web1 and web2: the website and its DB config   Part 5
soc-core/     soc-core: Prometheus, Alertmanager, blackbox,  Parts 8, 9, 10, 14
              Loki, Alloy, rsyslog, Grafana and the SOC
              gateway program and service
soc-mon/      soc-mon: the Nagios object file                Part 13
all-vms/      every VM: log forwarding, MariaDB health       Parts 11, 15, 19
              (infra, lb-db, web1 only), the automation
              executor and the sudo role rules
client1/      client1: Ulinzi HIDS (HIDS-main.zip) and its   Part 16
              service file

Placeholders you must replace before use:
  web1-web2/var/www/soc-config.php       YOUR_ENTERPRISE_PASSWORD
  soc-core/etc/prometheus/alertmanager.yml   YOUR_AUTOMATION_PIN
  infra/ldap/users.ldif                  PASTE_THE_SLAPPASSWD_HASH_HERE
  infra/ldap/roles.ldif                  the admin and analyst usernames

No passwords, API keys, PINs or ntfy topics are stored in these files.
