"""Chaîne complète : chapitres 1 à 3 + arbre de décision. Lancer : python -m src.main"""
from pathlib import Path

import numpy as np
import pandas as pd

from src.decision_tree import ArbreDecision
from src.features import agreger_flux, regularite, table_attributs_domaines
from src.generate_data import main as generer_donnees
from src.parse_logs import detecter_force_brute, lire_auth_log, succes_apres_echecs

RACINE = Path(__file__).resolve().parents[1]
RAW, PROC = RACINE / "data" / "raw", RACINE / "data" / "processed"
ATTRIBUTS = ["longueur", "entropie", "chiffres", "voyelles", "tirets", "consonnes_max"]


def separer(X, y, part_test=0.3, seed=0):
    # Découpage apprentissage/test stratifié
    rng = np.random.default_rng(seed)
    test = np.zeros(len(y), dtype=bool)
    for c in np.unique(y):
        idx = rng.permutation(np.where(y == c)[0])
        test[idx[: int(len(idx) * part_test)]] = True
    return X[~test], X[test], y[~test], y[test]


def exactitude(y_vrai, y_pred):
    return float((y_vrai == y_pred).mean())


def main():
    PROC.mkdir(parents=True, exist_ok=True)
    if not (RAW / "auth.log").exists():
        generer_donnees()

    # Chapitre 2 : journal SSH
    print("=== Chapitre 2 : journal SSH -> force brute ===")
    auth = lire_auth_log(RAW / "auth.log")
    suspects = detecter_force_brute(auth, fenetre="5min", seuil=20)
    suspects.to_csv(PROC / "force_brute_suspects.csv", index=False)
    print(suspects.groupby("ip")["echecs"].sum().sort_values(ascending=False))
    print("Succès depuis une IP suspecte :\n", succes_apres_echecs(auth, suspects)[["ts", "user", "ip"]])

    # Chapitre 3 : flux réseau
    print("\n=== Chapitre 3 : flux réseau -> agrégats et régularité ===")
    flux = pd.read_csv(RAW / "flows.csv")
    flux["ts"] = pd.to_datetime(flux["ts"], format="ISO8601")
    agg = agreger_flux(flux, "1min")
    agg.to_csv(PROC / "flux_agreges_1min.csv", index=False)
    print("Top ports distincts / minute :\n", agg.nlargest(3, "ports_distincts")[["src_ip", "ts", "ports_distincts"]])
    print("Top octets envoyés / minute :\n", agg.nlargest(3, "octets_env")[["src_ip", "ts", "octets_env"]])
    reg = regularite(flux)
    reg.to_csv(PROC / "regularite_paires.csv", index=False)
    print("Paires les plus régulières (beaconing ?) :\n",
          reg.head(3)[["src_ip", "dst_ip", "connexions", "intervalle_moyen", "coef_variation"]].round(3))

    # Chapitre 3 + arbre : domaines DGA
    print("\n=== Chapitre 3 + arbre : domaines DGA ===")
    dom = table_attributs_domaines(pd.read_csv(RAW / "domains.csv"))
    dom.to_csv(PROC / "domaines_attributs.csv", index=False)
    X, y = dom[ATTRIBUTS].to_numpy(float), dom["dga"].to_numpy()
    X_app, X_test, y_app, y_test = separer(X, y)
    arbre = ArbreDecision(profondeur_max=3, min_echantillons_feuille=5).fit(X_app, y_app, ATTRIBUTS)
    arbre.afficher()
    print("\nRègles SIEM :", *arbre.regles(), sep="\n  ")
    print("\nImportance des attributs :",
          dict(sorted(((a, round(float(v), 3)) for a, v in zip(ATTRIBUTS, arbre.importances_)), key=lambda t: -t[1])))
    print("Exactitude apprentissage :", round(exactitude(y_app, arbre.predict(X_app)), 3),
          "| test :", round(exactitude(y_test, arbre.predict(X_test)), 3))


if __name__ == "__main__":
    main()