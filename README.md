# Group 5 – Security Operations Centre (SOC)

## Project Overview

The **Security Operations Centre (SOC) Monitoring and Alerting System** is a project designed to monitor, detect, and respond to security incidents and infrastructure issues within a simulated enterprise network.

The system integrates multiple monitoring, logging, intrusion detection, and alerting tools into a centralized SOC environment. It provides real-time visibility into network activities, system health, and potential security threats while supporting automated responses to selected incidents.

The project is implemented using seven Debian 13 virtual machines running on VMware.

## Key Features

- **Centralized Monitoring:** Monitors servers, network services, and system resources.
- **Log Management:** Collects and centralizes logs from multiple virtual machines.
- **Intrusion Detection:** Uses Ulinzi HIDS to identify suspicious host activities.
- **Alert Management:** Collects security alerts and displays them on a centralized dashboard.
- **Notifications:** Supports email, SMS, and mobile push notifications.
- **Automated Response:** Supports automated firewall updates and disk space cleanup.
- **Load Balancing:** Distributes website traffic across two web servers.
- **Database Replication:** Implements MariaDB master-slave replication.
- **Access Control:** Uses LDAP for centralized user authentication and role management.

## Technologies Used

| Technology | Purpose |
|---|---|
| Debian 13 | Server operating system |
| VMware | Virtual machine environment |
| Prometheus | Metrics collection and monitoring |
| Grafana | Monitoring dashboards |
| Loki | Centralized log storage |
| Grafana Alloy | Log collection and forwarding |
| Alertmanager | Alert management |
| Zabbix | Infrastructure monitoring |
| Nagios Core | Service monitoring |
| Ulinzi HIDS | Host-based intrusion detection |
| HAProxy | Load balancing |
| MariaDB | Database management and replication |
| Apache | Web hosting |
| Exim4 | Mail server |
| Dovecot | Email delivery and access |
| LDAP | Centralized authentication |
| Python / Flask | SOC alert gateway and dashboard |
| PHP | Enterprise web portal |

## System Architecture

The project consists of seven virtual machines:

| Virtual Machine | IP Address | Main Responsibility |
|---|---|---|
| infra | 192.168.32.131 | DNS, email, LDAP and automation |
| soc-core | 192.168.32.132 | Central monitoring, logging and SOC dashboard |
| soc-mon | 192.168.32.133 | Zabbix and Nagios monitoring |
| lb-db | 192.168.32.134 | HAProxy and MariaDB master |
| web1 | 192.168.32.135 | Web server and MariaDB slave |
| web2 | 192.168.32.136 | Web server, NFS and Samba |
| client1 | 192.168.32.137 | Client machine and Ulinzi HIDS |

All virtual machines communicate through a host-only network using the `192.168.32.0/24` subnet.

## Project Structure

The repository contains configuration files and scripts organized according to their target virtual machines.

```text
soc/
├── files/
│   ├── infra/
│   │   ├── LDAP configuration
│   │   ├── Email automation
│   │   └── System services
│   │
│   ├── soc-core/
│   │   ├── Prometheus
│   │   ├── Alertmanager
│   │   ├── Grafana
│   │   ├── Loki
│   │   ├── Alloy
│   │   └── SOC Gateway
│   │
│   ├── soc-mon/
│   │   └── Nagios configuration
│   │
│   ├── lb-db/
│   │   └── HAProxy configuration
│   │
│   ├── web1-web2/
│   │   └── Website and database configuration
│   │
│   ├── client1/
│   │   └── Ulinzi HIDS
│   │
│   ├── all-vms/
│   │   ├── Log forwarding
│   │   ├── Monitoring scripts
│   │   └── System services
│   │
│   └── README.txt
│
└── Group5_SOC_Project_Documentation.pdf
```

## Installation and Configuration

The project is designed to run on seven Debian 13 virtual machines.

### Prerequisites

- VMware Workstation or an equivalent virtualization platform.
- Debian 13 installed on all seven virtual machines.
- At least 16 GB of host RAM.
- Network connectivity between the virtual machines.
- A configured host-only network.
- A Google account with an app password for email notifications.
- An Africa's Talking sandbox account for SMS notifications.
- The ntfy mobile application for push notifications.

### Setup

1. Create and configure the seven virtual machines.
2. Configure static IP addresses and hostnames.
3. Set up DNS and internal network communication.
4. Configure email services and LDAP authentication.
5. Deploy the web servers, database replication, and HAProxy.
6. Install and configure Prometheus, Grafana, Loki, Zabbix, and Nagios.
7. Deploy the SOC gateway and alert dashboard.
8. Configure centralized logging and notification channels.
9. Deploy Ulinzi HIDS on the client machine.
10. Configure and test automated responses.

**Important:** Refer to `Group5_SOC_Project_Documentation.pdf` for the complete installation commands and configuration procedures.

## Security Considerations

- Replace all configuration placeholders before deployment.
- Do not commit passwords, API keys, authentication tokens, or notification PINs.
- Use appropriate file permissions for sensitive configuration files.
- Restrict administrative access to authorized users.
- Keep system services and packages updated.
- Use the intended internal network for SOC communication.

## Project Objective

The main objective is to demonstrate how different cybersecurity and infrastructure monitoring technologies can work together to provide centralized visibility, threat detection, alert management, and automated incident response within an enterprise environment.

## Contributors

**Group 5**

## License

This project was developed for educational and academic purposes.
