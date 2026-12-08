import os
import csv
from analyzer import analyze_email

SAMPLES_DIR = "samples"

def get_type(filename):
    name = filename.lower()
    if "phish" in name:
        return "Phishing"
    if "legit" in name:
        return "Legitimate"
    return "Unknown"

def is_correct(actual_type, verdict):
    if actual_type == "Phishing":
        return "YES" if verdict in ("High Risk", "Medium Risk") else "NO (missed)"
    if actual_type == "Legitimate":
        return "YES" if verdict == "Low Risk" else "NO (false positive)"
    return "?"

def main():
    files = sorted(f for f in os.listdir(SAMPLES_DIR) if f.endswith(".eml"))
    if not files:
        print("No .eml files in samples/")
        return

    rows = []
    for i, filename in enumerate(files, start=1):
        path = os.path.join(SAMPLES_DIR, filename)
        with open(path, "rb") as f:
            data = f.read()
        result = analyze_email(data)
        actual = get_type(filename)
        correct = is_correct(actual, result["verdict"])
        reasons = "; ".join(result["reasons"]) if result["reasons"] else "None"
        rows.append({
            "num": i, "file": filename, "type": actual,
            "score": result["score"], "verdict": result["verdict"],
            "correct": correct, "reasons": reasons,
        })
        print(f"{i:2}. {filename:20} {result['score']:3}/100  {result['verdict']:12} {correct}")

    with open("test_results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["num", "file", "type", "score", "verdict", "correct", "reasons"])
        writer.writeheader()
        writer.writerows(rows)

    phish = [r for r in rows if r["type"] == "Phishing"]
    legit = [r for r in rows if r["type"] == "Legitimate"]
    detected = sum(1 for r in phish if r["correct"] == "YES")
    false_pos = sum(1 for r in legit if r["correct"].startswith("NO"))

    print("\n--- SUMMARY ---")
    print(f"Phishing detected: {detected}/{len(phish)}")
    print(f"False positives:   {false_pos}/{len(legit)}")
    print(f"Results saved to:  test_results.csv")

if __name__ == "__main__":
    main()
