"""Arbre de décision CART from scratch (NumPy uniquement, sans scikit-learn)."""
import numpy as np


def impurete(comptes, critere="gini"):
    # Gini : 1 - somme(p²) ; Entropie : -somme(p * log2 p)
    comptes = np.asarray(comptes, dtype=float)
    n = comptes.sum(axis=-1, keepdims=True)
    p = np.divide(comptes, n, out=np.zeros_like(comptes), where=n > 0)
    if critere == "gini":
        return 1.0 - (p ** 2).sum(axis=-1)
    if critere == "entropie":
        plogp = np.where(p > 0, p * np.log2(np.where(p > 0, p, 1)), 0.0)
        return -plogp.sum(axis=-1)
    raise ValueError("critere doit valoir 'gini' ou 'entropie'")


class Noeud:
    def __init__(self, comptes, profondeur):
        self.comptes = comptes      # effectifs par classe
        self.profondeur = profondeur
        self.attribut = None        # None = feuille
        self.seuil = None
        self.gain = 0.0
        self.gauche = None          # x <= seuil
        self.droite = None          # x > seuil

    @property
    def est_feuille(self):
        return self.attribut is None

    @property
    def probas(self):
        return self.comptes / self.comptes.sum()


class ArbreDecision:
    def __init__(self, profondeur_max=5, min_echantillons_split=2, min_echantillons_feuille=1,
                 critere="gini", gain_min=0.0):
        self.profondeur_max = profondeur_max
        self.min_echantillons_split = min_echantillons_split
        self.min_echantillons_feuille = min_echantillons_feuille
        self.critere = critere
        self.gain_min = gain_min

    # --- Apprentissage ---
    def fit(self, X, y, noms_attributs=None):
        X = np.asarray(X, dtype=float)
        y = np.asarray(y)
        self.classes_, y_idx = np.unique(y, return_inverse=True)
        self.n_classes_ = len(self.classes_)
        self.n_attributs_ = X.shape[1]
        self.noms_attributs_ = list(noms_attributs) if noms_attributs is not None \
            else [f"x{j}" for j in range(self.n_attributs_)]
        self.importances_ = np.zeros(self.n_attributs_)
        self.racine_ = self._construire(X, y_idx, profondeur=0)
        total = self.importances_.sum()
        if total > 0:
            self.importances_ /= total
        return self

    def _construire(self, X, y, profondeur):
        # Construction récursive de l'arbre
        noeud = Noeud(np.bincount(y, minlength=self.n_classes_).astype(float), profondeur)
        n = len(y)
        # Conditions d'arrêt
        if (profondeur >= self.profondeur_max or n < self.min_echantillons_split
                or np.count_nonzero(noeud.comptes) == 1):
            return noeud
        j, seuil, gain = self._meilleure_coupure(X, y)
        if j is None or gain <= self.gain_min:
            return noeud
        masque = X[:, j] <= seuil
        noeud.attribut, noeud.seuil, noeud.gain = j, seuil, gain
        self.importances_[j] += gain * n
        noeud.gauche = self._construire(X[masque], y[masque], profondeur + 1)
        noeud.droite = self._construire(X[~masque], y[~masque], profondeur + 1)
        return noeud

    def _meilleure_coupure(self, X, y):
        # Teste tous les attributs et seuils, garde le plus grand gain
        n = len(y)
        Y = np.eye(self.n_classes_)[y]
        parent = impurete(Y.sum(0), self.critere)
        n_g = np.arange(1, n)
        n_d = n - n_g
        taille_ok = (n_g >= self.min_echantillons_feuille) & (n_d >= self.min_echantillons_feuille)
        meilleur = (None, None, 0.0)
        for j in range(X.shape[1]):
            ordre = np.argsort(X[:, j], kind="mergesort")
            xs, Ys = X[ordre, j], Y[ordre]
            gauche = np.cumsum(Ys, axis=0)[:-1]
            droite = Ys.sum(0) - gauche
            valide = taille_ok & (xs[1:] != xs[:-1])
            if not valide.any():
                continue
            pond = (n_g * impurete(gauche, self.critere) + n_d * impurete(droite, self.critere)) / n
            pond[~valide] = np.inf
            i = int(np.argmin(pond))
            gain = parent - pond[i]
            if gain > meilleur[2]:
                meilleur = (j, (xs[i] + xs[i + 1]) / 2.0, gain)
        return meilleur

    # --- Prédiction ---
    def _feuille(self, x):
        noeud = self.racine_
        while not noeud.est_feuille:
            noeud = noeud.gauche if x[noeud.attribut] <= noeud.seuil else noeud.droite
        return noeud

    def predict_proba(self, X):
        X = np.asarray(X, dtype=float)
        return np.array([self._feuille(x).probas for x in X])

    def predict(self, X):
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]

    # --- Lisibilité ---
    def profondeur(self, noeud=None):
        noeud = noeud or self.racine_
        return 0 if noeud.est_feuille else 1 + max(self.profondeur(noeud.gauche), self.profondeur(noeud.droite))

    def afficher(self, noeud=None, decalage=""):
        # Affiche l'arbre en texte
        noeud = noeud or self.racine_
        if noeud.est_feuille:
            k = int(np.argmax(noeud.comptes))
            print(f"{decalage}-> classe {self.classes_[k]}  (p={noeud.probas[k]:.2f}, n={int(noeud.comptes.sum())})")
            return
        nom = self.noms_attributs_[noeud.attribut]
        print(f"{decalage}si {nom} <= {noeud.seuil:.3f} :")
        self.afficher(noeud.gauche, decalage + "    ")
        print(f"{decalage}sinon ({nom} > {noeud.seuil:.3f}) :")
        self.afficher(noeud.droite, decalage + "    ")

    def regles(self, classe_alerte=1, proba_min=0.5):
        # Traduit l'arbre en règles SIEM (exercice 4.1)
        k = int(np.where(self.classes_ == classe_alerte)[0][0])
        regles = []

        def parcourir(noeud, conditions):
            if noeud.est_feuille:
                if noeud.probas[k] >= proba_min:
                    cond = " ET ".join(conditions) or "VRAI"
                    regles.append(f"SI {cond} ALORS alerte (p={noeud.probas[k]:.2f}, n={int(noeud.comptes.sum())})")
                return
            nom = self.noms_attributs_[noeud.attribut]
            parcourir(noeud.gauche, conditions + [f"{nom} <= {noeud.seuil:.3f}"])
            parcourir(noeud.droite, conditions + [f"{nom} > {noeud.seuil:.3f}"])

        parcourir(self.racine_, [])
        return regles


if __name__ == "__main__":
    # Test : classe 1 si a > 0.5 ET b > 0.3
    rng = np.random.default_rng(0)
    X = rng.random((500, 2))
    y = ((X[:, 0] > 0.5) & (X[:, 1] > 0.3)).astype(int)
    arbre = ArbreDecision(profondeur_max=3).fit(X, y, ["a", "b"])
    arbre.afficher()
    print("exactitude :", (arbre.predict(X) == y).mean())
    print("\n".join(arbre.regles()))