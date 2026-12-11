"""Ch. 2 — Extraction d'un journal SSH et détection de force brute (Programme 2.1)."""
import re
from pathlib import Path

import pandas as pd

# Expression régulière : extrait date, état, utilisateur et IP
MOTIF = re.compile(
    r"^(?P<ts>\w{3}\s+\d+ [\d:]{8}) \S+ sshd\[\d+\]: "
    r"(?P<etat>Failed|Accepted) password for (?P<invalide>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)


def lire_auth_log(chemin, annee=2026):
    # Lit le journal et retourne un DataFrame
    with open(chemin, encoding="utf-8", errors="replace") as f:
        lignes = [m.groupdict() for l in f if (m := MOTIF.search(l))]
    df = pd.DataFrame(lignes)
    # syslog n'a pas d'année : on l'ajoute
    ts = str(annee) + " " + df["ts"].str.replace(r"\s+", " ", regex=True)
    df["ts"] = pd.to_datetime(ts, format="%Y %b %d %H:%M:%S")
    df["invalide"] = df["invalide"].notna()
    return df


def detecter_force_brute(df, fenetre="5min", seuil=20):
    # Règle simple : nombre d'échecs par IP et par fenêtre >= seuil
    echecs = df[df["etat"] == "Failed"]
    par_ip = (echecs.set_index("ts").groupby("ip")
              .resample(fenetre).size().rename("echecs").reset_index())
    return par_ip[par_ip["echecs"] >= seuil].sort_values("echecs", ascending=False)


def succes_apres_echecs(df, suspects):
    # Connexions réussies depuis une IP suspecte = compromission probable
    return df[(df["etat"] == "Accepted") & df["ip"].isin(suspects["ip"].unique())]


if __name__ == "__main__":
    racine = Path(__file__).resolve().parents[1]
    df = lire_auth_log(racine / "data" / "raw" / "auth.log")
    suspects = detecter_force_brute(df)
    print(suspects.groupby("ip")["echecs"].agg(["count", "max", "sum"]))
    print("\nCompromissions probables :\n", succes_apres_echecs(df, suspects))