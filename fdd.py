import csv

with open("iscp_pii_dataset_-_Sheet1.csv", encoding="utf-8") as f:
    reader = csv.reader(f)
    header = next(reader)
    print(header)
