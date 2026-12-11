# Data Science et IA pour la cybersécurité — Projet

Module **Data Science et Intelligence Artificielle**, Master 1 Cybersécurité,
Faculté des Sciences et Techniques, Université de Nouakchott (2026–2027).

Mise en œuvre des chapitres 1 à 3 et d'un arbre de décision sans scikit-learn.

## Structure

```
├── data/
│   ├── raw/              # données brutes générées
│   └── processed/        # attributs calculés
├── notebooks/
│   └── 01_exploration.ipynb
├── src/
│   ├── generate_data.py  # Ch. 1-2 : génération des données
│   ├── parse_logs.py     # Ch. 2 : regex + détection de force brute
│   ├── features.py       # Ch. 3 : entropie, attributs, agrégats
│   ├── decision_tree.py  # Arbre de décision from scratch
│   └── main.py           # chaîne complète
├── requirements.txt
└── README.md
```

## Installation

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Utilisation

```bash
python -m src.generate_data
python -m src.main
python -m src.decision_tree
```

## Données

Toutes les données sont synthétiques (aucune donnée réelle, aucun logiciel malveillant).