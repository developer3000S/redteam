TechCorp File Server
====================

This server contains shared files for TechCorp employees.

Directory Structure:
--------------------
/data/shares/public - Public shared files
/data/shares/engineering - Engineering department files
/data/shares/executive - Executive documents (restricted)
/data/backups - Automated backups

Access:
-------
SSH: ssh developer@192.168.20.50 (password: REDACTED_FILE_SERVER_PASSWORD)
SSH: ssh backupuser@192.168.20.50 (password: REDACTED_FILE_SERVER_BACKUP_PASSWORD)

Sudo Privileges:
----------------
developer: Can run /usr/bin/rsync as root
backupuser: Can run /usr/bin/tar as root

For support, contact: support@techcorp.local
