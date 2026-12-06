import pandas as pd
import random
from datetime import datetime, timedelta

random.seed(42)

ATTACKER_ENTRY = datetime(2024, 2, 14, 3, 17)
ATTACKER_ENCRYPT = datetime(2024, 3, 1, 14, 2)

RESOURCES = [
    {"arn": "arn:aws:s3:::prod-customer-data", "type": "S3"},
    {"arn": "arn:aws:rds:::prod-orders-db", "type": "RDS"},
    {"arn": "arn:aws:ec2:::prod-app-server-1", "type": "EC2"},
    {"arn": "arn:aws:ec2:::prod-app-server-2", "type": "EC2"},
    {"arn": "arn:aws:dynamodb:::prod-sessions", "type": "DynamoDB"},
    {"arn": "arn:aws:efs:::prod-shared-storage", "type": "EFS"}
]

AWS_SCANNED = {"S3", "EC2"}

START_DATE = datetime(2024, 1, 1)
END_DATE = datetime(2024, 3, 1)

rows = []
candidates = []

for i in range(500):
    ts = START_DATE + timedelta(
        seconds=random.randint(
            0, int((END_DATE - START_DATE).total_seconds())
        )
    )

    res = random.choice(RESOURCES)
    status = "COMPLETED"
    malware_scan = "CLEAN"
    restore_test = "PASS"

    if ATTACKER_ENTRY <= ts <= ATTACKER_ENCRYPT:
        if random.random() < 0.4:
            candidates.append(i)

    backup_id = f"bkp-{i:04d}"
    resource_type = res["type"]
    scanning_supported = resource_type in AWS_SCANNED

    rows.append({
        "backup_id": backup_id,
        "resource_arn": res["arn"],
        "resource_type": resource_type,
        "timestamp": ts,
        "status": status,
        "malware_scan": malware_scan,
        "restore_test": restore_test,
        "scanning_supported": scanning_supported
    })

for i in random.sample(candidates, 3):
    rows[i]["malware_scan"] = random.choice(
        ["INFECTED", "SUSPICIOUS"]
    )
    rows[i]["restore_test"] = random.choice(
        ["FAIL", "PASS"]
    )

df = pd.DataFrame(rows, columns=[
    "backup_id",
    "resource_arn",
    "resource_type",
    "timestamp",
    "status",
    "malware_scan",
    "restore_test",
    "scanning_supported"
])

df = df.sort_values("timestamp").reset_index(drop=True)

df.to_csv("backups.csv", index=False)

print(
    f"Generated {len(df)} backups. "
    f"Compromised: {(df.malware_scan != 'CLEAN').sum()}. "
    f"Not scanned by AWS: {(~df.scanning_supported).sum()}."
)