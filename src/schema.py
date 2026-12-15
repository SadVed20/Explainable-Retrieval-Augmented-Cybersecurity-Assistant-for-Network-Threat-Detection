"""NSL-KDD fields in file order and the attack families used in the reports."""

FEATURE_GROUPS = {
    "Basic": {
        "duration": "Connection duration in seconds",
        "protocol_type": "Transport protocol",
        "service": "Destination network service",
        "flag": "Connection status flag",
        "src_bytes": "Bytes from source to destination",
        "dst_bytes": "Bytes from destination to source",
        "land": "Same source and destination host/port indicator",
        "wrong_fragment": "Number of wrong fragments",
        "urgent": "Number of urgent packets",
    },
    "Content": {
        "hot": "Count of hot indicators",
        "num_failed_logins": "Failed login count",
        "logged_in": "Successful login indicator",
        "num_compromised": "Compromised condition count",
        "root_shell": "Root shell obtained indicator",
        "su_attempted": "su root attempt indicator",
        "num_root": "Root access count",
        "num_file_creations": "File creation count",
        "num_shells": "Shell prompt count",
        "num_access_files": "Access control file operation count",
        "num_outbound_cmds": "Outbound command count",
        "is_host_login": "Host login indicator",
        "is_guest_login": "Guest login indicator",
    },
    "Time-based": {
        "count": "Connections to same host in recent two-second window",
        "srv_count": "Connections to same service in recent two-second window",
        "serror_rate": "Same-host SYN error rate",
        "srv_serror_rate": "Same-service SYN error rate",
        "rerror_rate": "Same-host REJ error rate",
        "srv_rerror_rate": "Same-service REJ error rate",
        "same_srv_rate": "Same-host connections using same service rate",
        "diff_srv_rate": "Same-host connections using different services rate",
        "srv_diff_host_rate": "Same-service connections to different hosts rate",
    },
    "Host-based": {
        "dst_host_count": "Destination host connection count in host-based window",
        "dst_host_srv_count": "Destination host same-service connection count",
        "dst_host_same_srv_rate": "Destination host same-service rate",
        "dst_host_diff_srv_rate": "Destination host different-service rate",
        "dst_host_same_src_port_rate": "Destination host same-source-port rate",
        "dst_host_srv_diff_host_rate": "Destination host service different-host rate",
        "dst_host_serror_rate": "Destination host SYN error rate",
        "dst_host_srv_serror_rate": "Destination host service SYN error rate",
        "dst_host_rerror_rate": "Destination host REJ error rate",
        "dst_host_srv_rerror_rate": "Destination host service REJ error rate",
    },
}
FEATURES = [name for group in FEATURE_GROUPS.values() for name in group]
CATEGORICAL = {"protocol_type", "service", "flag"}
COLUMNS = FEATURES + ["attack_label", "difficulty"]

GROUPS = {
    "Normal": "normal",
    "DoS": "back land neptune pod smurf teardrop mailbomb apache2 processtable udpstorm",
    "Probe": "ipsweep nmap portsweep satan mscan saint",
    "R2L": (
        "ftp_write guess_passwd imap multihop phf spy warezclient warezmaster "
        "sendmail named snmpgetattack snmpguess xlock xsnoop worm"
    ),
    "U2R": "buffer_overflow loadmodule perl rootkit httptunnel ps sqlattack xterm",
}
FAMILIES = list(GROUPS)
ATTACK_MAPPING = {
    label: family for family, labels in GROUPS.items() for label in labels.split()
}

# Expected (total rows, normal rows) in the full partitions.
EXPECTED = {"Train": (125_973, 67_343), "Test": (22_544, 9_711)}
FILES = {"Train": "KDDTrain+", "Test": "KDDTest+"}
