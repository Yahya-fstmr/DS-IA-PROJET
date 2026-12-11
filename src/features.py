"""Ch. 3 — Ingénierie des attributs."""
import math
from collections import Counter

import numpy as np
import pandas as pd

VOYELLES = set("aeiouy")


# --- 3.3 Attributs lexicaux et entropie ---

def entropie(s):
    # Entropie de Shannon : H(s) = -somme(p * log2 p)
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) + 0.0


def max_consonnes_consecutives(s):
    # Plus longue suite de consonnes
    meilleur = courant = 0
    for ch in s:
        courant = courant + 1 if ch.isalpha() and ch not in VOYELLES else 0
        meilleur = max(meilleur, courant)
    return meilleur


def attributs_domaine(d):
    # Attributs lexicaux d'un nom de domaine (Programme 3.1)
    nom = d.lower().split(".")[0]
    n = len(nom) or 1
    return {
        "longueur": len(nom),
        "entropie": entropie(nom),
        "chiffres": sum(ch.isdigit() for ch in nom) / n,
        "voyelles": sum(ch in VOYELLES for ch in nom) / n,
        "tirets": nom.count("-"),
        "consonnes_max": max_consonnes_consecutives(nom),
        "niveaux": d.count("."),
    }


def ngrammes(s, n=3):
    # n-grammes de caractères
    s = f"^{s}$"
    return Counter(s[i:i + n] for i in range(len(s) - n + 1))


def table_attributs_domaines(df, colonne="domaine"):
    # Ajoute les attributs à chaque domaine
    return pd.concat([df, pd.DataFrame([attributs_domaine(d) for d in df[colonne]], index=df.index)], axis=1)


# --- 3.2 Attributs temporels et agrégés ---

def agreger_flux(flux, fenetre="1min"):
    # Agrégats par machine source et par fenêtre
    g = flux.set_index("ts").groupby("src_ip").resample(fenetre)
    agg = pd.DataFrame({
        "connexions": g.size(),
        "ports_distincts": g["dst_port"].nunique(),
        "destinations_distinctes": g["dst_ip"].nunique(),
        "octets_env": g["octets_env"].sum(),
        "octets_rec": g["octets_rec"].sum(),
    })
    agg = agg[agg["connexions"] > 0].reset_index()
    agg["ratio_env_rec"] = agg["octets_env"] / (agg["octets_rec"] + 1)
    return agg


def regularite(flux, min_connexions=10):
    # Régularité des intervalles (faible écart-type = beaconing)
    lignes = []
    for (src, dst), g in flux.sort_values("ts").groupby(["src_ip", "dst_ip"]):
        if len(g) < min_connexions:
            continue
        inter = g["ts"].diff().dt.total_seconds().dropna()
        lignes.append({"src_ip": src, "dst_ip": dst, "connexions": len(g),
                       "intervalle_moyen": inter.mean(), "intervalle_ecart_type": inter.std(),
                       "coef_variation": inter.std() / inter.mean() if inter.mean() else np.nan})
    return pd.DataFrame(lignes).sort_values("coef_variation")


# --- 3.5 Encodage et normalisation ---

class LogStandardiseur:
    # log(1+x) puis standardisation, ajustée sur l'apprentissage seulement

    def fit(self, X):
        Z = np.log1p(np.asarray(X, dtype=float))
        self.moyenne_, self.ecart_type_ = Z.mean(0), Z.std(0) + 1e-12
        return self

    def transform(self, X):
        return (np.log1p(np.asarray(X, dtype=float)) - self.moyenne_) / self.ecart_type_


def one_hot(serie, modalites=None):
    # Encodage one-hot
    modalites = modalites if modalites is not None else sorted(serie.unique())
    return pd.DataFrame({f"{serie.name}={m}": (serie == m).astype(int) for m in modalites})


if __name__ == "__main__":
    for d in ["google.com", "nouakchottsante.mr", "xkqzvbrtw.net", "a3f9c01be7d2.biz"]:
        print(f"{d:22s}", {k: round(v, 2) for k, v in attributs_domaine(d).items()})