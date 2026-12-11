"""Génération de données de sécurité synthétiques (ch. 1-2)."""
from datetime import datetime, timedelta
from pathlib import Path
import random
import string

import numpy as np
import pandas as pd

RACINE = Path(__file__).resolve().parents[1]
RAW = RACINE / "data" / "raw"
DEBUT = datetime(2026, 11, 2, 0, 0, 0)
UTILISATEURS = ["ahmed", "fatima", "mohamed", "aicha", "sidi", "mariem", "oumar", "khadija"]
NOMS_ATTAQUE = ["root", "admin", "test", "oracle", "ubuntu", "pi", "guest", "user", "postgres", "ftp"]


def _horodatage_syslog(t):
    # Format syslog : 'Nov  3 10:42:17'
    return f"{t.strftime('%b')} {t.day:>2} {t.strftime('%H:%M:%S')}"


def _instant_bureau(rng):
    # Instant aléatoire, surtout aux heures de bureau
    jour = rng.randint(0, 6)
    heure = rng.randint(8, 17) if rng.random() < 0.85 else rng.randint(0, 23)
    return DEBUT + timedelta(days=jour, hours=heure, minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))


def generer_auth_log(chemin, n_normaux=3000, seed=0):
    rng = random.Random(seed)
    evenements = []

    # Activité normale
    for _ in range(n_normaux):
        t = _instant_bureau(rng)
        u, ip = rng.choice(UTILISATEURS), f"10.0.4.{rng.randint(10, 60)}"
        port = rng.randint(40000, 65000)
        etat = "Failed" if rng.random() < 0.08 else "Accepted"
        evenements.append((t, f"{etat} password for {u} from {ip} port {port} ssh2"))

    # Force brute rapide
    for ip in ["203.0.113.9", "198.51.100.47", "192.0.2.200"]:
        t = DEBUT + timedelta(days=rng.randint(0, 6), hours=rng.randint(0, 23))
        for _ in range(rng.randint(200, 500)):
            t += timedelta(seconds=rng.uniform(0.5, 3))
            u = rng.choice(NOMS_ATTAQUE)
            invalide = "invalid user " if u not in ("root",) else ""
            evenements.append((t, f"Failed password for {invalide}{u} from {ip} port {rng.randint(30000, 65000)} ssh2"))

    # Force brute lente
    t = DEBUT + timedelta(days=2)
    for _ in range(300):
        t += timedelta(seconds=rng.uniform(150, 250))
        evenements.append((t, f"Failed password for invalid user {rng.choice(NOMS_ATTAQUE)} from 203.0.113.77 port {rng.randint(30000, 65000)} ssh2"))

    # Compromission réussie
    t = DEBUT + timedelta(days=4, hours=3, minutes=12)
    evenements.append((t, f"Accepted password for oumar from 198.51.100.47 port 51122 ssh2"))

    evenements.sort(key=lambda e: e[0])
    with open(chemin, "w", encoding="utf-8") as f:
        for t, msg in evenements:
            f.write(f"{_horodatage_syslog(t)} srv01 sshd[{rng.randint(1000, 30000)}]: {msg}\n")
    return len(evenements)


def generer_flux(chemin, n_normaux=8000, seed=0):
    rng = np.random.default_rng(seed)
    pyr = random.Random(seed)
    lignes = []
    externes = [f"203.0.113.{i}" for i in range(1, 60)] + [f"198.51.100.{i}" for i in range(1, 30)]

    # Trafic normal
    for _ in range(n_normaux):
        t = _instant_bureau(pyr)
        port = pyr.choices([443, 80, 53, 22], weights=[70, 15, 13, 2])[0]
        proto = "UDP" if port == 53 else "TCP"
        pe, pr = int(rng.integers(1, 60)), int(rng.integers(1, 80))
        lignes.append(dict(ts=t, src_ip=f"10.0.4.{pyr.randint(10, 60)}", src_port=pyr.randint(40000, 65000),
                           dst_ip=pyr.choice(externes), dst_port=port, proto=proto,
                           duree=round(float(rng.exponential(5)), 3), paquets_env=pe, paquets_rec=pr,
                           octets_env=int(rng.lognormal(7, 1)), octets_rec=int(rng.lognormal(9, 1.5)),
                           scenario="normal"))

    # Balayage de ports
    t = DEBUT + timedelta(days=1, hours=14)
    for port in pyr.sample(range(1, 10000), 1500):
        t += timedelta(milliseconds=pyr.randint(20, 200))
        lignes.append(dict(ts=t, src_ip="10.0.4.66", src_port=pyr.randint(40000, 65000), dst_ip="10.0.4.5",
                           dst_port=port, proto="TCP", duree=0.001, paquets_env=1, paquets_rec=1,
                           octets_env=60, octets_rec=54, scenario="balayage"))

    # Exfiltration
    t = DEBUT + timedelta(days=3, hours=1)
    for _ in range(40):
        t += timedelta(minutes=pyr.randint(1, 5))
        lignes.append(dict(ts=t, src_ip="10.0.4.77", src_port=pyr.randint(40000, 65000), dst_ip="203.0.113.250",
                           dst_port=443, proto="TCP", duree=round(pyr.uniform(20, 60), 3), paquets_env=4000,
                           paquets_rec=300, octets_env=int(rng.normal(5e6, 5e5)), octets_rec=20000,
                           scenario="exfiltration"))

    # Beaconing (toutes les 60 s)
    t = DEBUT + timedelta(days=5)
    for _ in range(600):
        t += timedelta(seconds=60 + pyr.uniform(-2, 2))
        lignes.append(dict(ts=t, src_ip="10.0.4.88", src_port=pyr.randint(40000, 65000), dst_ip="198.51.100.23",
                           dst_port=443, proto="TCP", duree=0.4, paquets_env=5, paquets_rec=5,
                           octets_env=420, octets_rec=380, scenario="beaconing"))

    df = pd.DataFrame(lignes).sort_values("ts").reset_index(drop=True)
    df.to_csv(chemin, index=False, date_format="%Y-%m-%d %H:%M:%S.%f")
    return len(df)


MOTS = ["mail", "shop", "bank", "news", "cloud", "data", "app", "web", "info", "tech", "market", "sante",
        "univ", "nouakchott", "sahara", "media", "sport", "travel", "school", "service", "online", "store",
        "home", "green", "digital", "press", "radio", "maps", "photo", "music", "atlas", "medina", "desert",
        "ocean", "agri", "energie", "finance", "poste", "telecom", "edu", "sante", "voyage", "auto"]
TLD = ["com", "org", "net", "mr", "fr", "info"]


def generer_domaines(chemin, n_legitimes=1500, n_dga=500, seed=0):
    rng = random.Random(seed)
    lignes = []
    # Domaines légitimes
    for _ in range(n_legitimes):
        nom = "".join(rng.sample(MOTS, rng.choice([1, 2, 2, 3])))
        if rng.random() < 0.1:
            nom += str(rng.randint(1, 99))
        if rng.random() < 0.1:
            nom = nom[: len(nom) // 2] + "-" + nom[len(nom) // 2:]
        lignes.append((f"{nom}.{rng.choice(TLD)}", 0))
    # Domaines DGA
    for _ in range(n_dga):
        n = rng.randint(10, 22)
        alphabet = string.ascii_lowercase if rng.random() < 0.8 else "0123456789abcdef"
        lignes.append(("".join(rng.choice(alphabet) for _ in range(n)) + "." + rng.choice(["com", "net", "info", "biz"]), 1))
    rng.shuffle(lignes)
    pd.DataFrame(lignes, columns=["domaine", "dga"]).to_csv(chemin, index=False)
    return len(lignes)


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    print("auth.log    :", generer_auth_log(RAW / "auth.log"), "lignes")
    print("flows.csv   :", generer_flux(RAW / "flows.csv"), "flux")
    print("domains.csv :", generer_domaines(RAW / "domains.csv"), "domaines")


if __name__ == "__main__":
    main()