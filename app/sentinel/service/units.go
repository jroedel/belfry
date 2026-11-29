package service

// The units Install writes. Their paths are the real ones, whatever
// Host.Root says.
//
// The service starts only once the sentinel is enrolled
// (ConditionPathExists), so an installed sentinel waiting for its code
// doesn't fail and restart every ten seconds. Otherwise it is always
// restarted, however often it fails, because nobody will come to restart a
// box in a cupboard; RestartPreventExitStatus is its one way to stay
// stopped, used when it has asked the helper to stop or remove it.
//
// The journal is read as a member of systemd-journal (docs/04, R9), which
// every systemd distribution has.
//
// The capabilities are the two docs/04 names: CAP_NET_RAW for ICMP and the
// listeners, CAP_NET_ADMIN for moving its own interfaces. The rest of the
// hardening keeps the service to its own state folder.

const serviceUnit = `# Written by sentinel install; sentinel uninstall removes it.
[Unit]
Description=belfry sentinel
Documentation=https://github.com/jroedel/belfry/blob/main/docs/04-the-sentinel.md
Wants=network-online.target
After=network-online.target
ConditionPathExists=/var/lib/sentinel/identity.json
StartLimitIntervalSec=0

[Service]
User=sentinel
Group=sentinel
SupplementaryGroups=systemd-journal
ExecStart=/opt/sentinel/sentinel run
Restart=always
RestartSec=10s
RestartPreventExitStatus=3
StateDirectory=sentinel
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`

const pathUnit = `# Written by sentinel install; sentinel uninstall removes it.
[Unit]
Description=belfry sentinel: requests to its root helper

[Path]
DirectoryNotEmpty=/var/lib/sentinel/requests

[Install]
WantedBy=multi-user.target
`

const helperUnit = `# Written by sentinel install; sentinel uninstall removes it.
[Unit]
Description=belfry sentinel: root helper

[Service]
Type=oneshot
ExecStart=/opt/sentinel/sentinel helper
`
