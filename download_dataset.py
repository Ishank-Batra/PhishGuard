import urllib.request
import os

print("Downloading phishing dataset...")

# Phishing URLs from PhishTank (open dataset)
url = "https://raw.githubusercontent.com/ebubekirbbr/pdd/master/input/train.csv"
output = "dataset.csv"

urllib.request.urlretrieve(url, output)

print(f"Done! Saved as {output}")

# Quick peek at the data
import pandas as pd
df = pd.read_csv(output)
print(f"\nTotal rows: {len(df)}")
print(f"Columns: {df.columns.tolist()}")
print(f"\nFirst 3 rows:")
print(df.head(3))