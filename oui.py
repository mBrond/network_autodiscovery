import csv
from pathlib import Path

# oui.csv fica na mesma pasta deste arquivo, independente do diretório atual
OUI_CSV = Path(__file__).resolve().parent / "oui.csv"

def load_oui(caminho=OUI_CSV) -> dict[str, str]:
    oui_db = {}

    with open(caminho, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)

        for row in reader:
            assignment = row["Assignment"].strip().upper()
            organization = row["Organization Name"].strip()
            oui_db[assignment] = organization
            
    return oui_db

def get_fabricante(mac: str, oui_db: dict[str, str]) -> str:
    assignment = mac.replace(":", "").upper()[:6]

    return oui_db.get(assignment, "Desconhecido")