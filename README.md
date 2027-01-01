# Eclipse pour macOS · 2.1.0-rc.3

Application SwiftUI et console Rust pour administrer un Mac et des machines autorisées via OpenSSH. Le centre de sécurité utilise des règles et des statistiques locales. La supervision est facultative. Cette édition est une candidate de test, sans service préconfiguré.

## Compiler et lancer sans installation

Sur Apple Silicon avec macOS 14 ou ultérieur, utiliser les outils de développement Xcode récents, Rust stable, Python 3.9 ou ultérieur, Git, Perl et Make. La première préparation récupère les dépendances Cargo verrouillées et SwiftTerm épinglé. Travailler dans un dossier de compilation neuf, sans sudo.

```sh
cargo fetch --locked
bash gui/build.sh
```

Conserver séparément la dernière empreinte imprimée. Vérifier la provenance des sources avant compilation. Depuis la même copie de confiance, remplacer la valeur entre guillemets par cette empreinte de 64 caractères.

```sh
MANIFEST="empreinte_du_manifeste"
bash gui/install.sh --check "$MANIFEST" && open target/Eclipse.app
target/release/eclipse --tui
```

## Installation facultative

Sur un compte de test dédié sans ancienne installation, après les vérifications, fermer Eclipse et arrêter les planifications. Utiliser le même dossier et la même variable MANIFEST.

```sh
bash install-eclipse.sh &&
bash gui/install.sh --install "$MANIFEST" &&
bash gui/install.sh --status
```

La commande modifie le PATH de Zsh. La paire associe la commande locale au moteur embarqué. En cas de refus, conserver les fichiers et vérifier la compatibilité. Ne pas remplacer une édition existante à la main. Voir [les précautions et la reprise](SECURITE.md).

**Anciennes notes** — Cette édition utilise un identifiant et un dossier de coffre distincts. Avant de changer d’édition, exporter les notes depuis l’ancienne application dans une archive chiffrée, puis vérifier leur restauration dans le nouveau coffre. Conserver les originaux. Les autres données locales peuvent partager des chemins entre éditions, d’où le compte de test séparé.

## Bloc-notes privé

Ouvre **Bloc-notes** sous Réglages et déverrouille le coffre avec Touch ID sur un Mac avec Secure Enclave. Cmd+N crée une note, Cmd+S enregistre et Cmd+L verrouille. Si Eclipse signale un brouillon chiffré uniquement en mémoire, garde l’application ouverte, libère de l’espace et déverrouille le coffre à nouveau.

Le menu **…** propose l’import des anciennes notes JSONL, l’export chiffré et la restauration. Avant de modifier les empreintes ou de changer de Mac, crée une copie portable et conserve séparément sa phrase de récupération. Les anciennes notes JSONL restent en clair dans leur fichier d’origine. La console ne les lit plus. Ce coffre possède son propre identifiant de Trousseau. Pour transférer des notes entre deux éditions, utilise une copie portable.

## Activité, sécurité et Docker

Dans Activité, filtre les événements et ouvre une entrée pour consulter les détails. Les scripts et automatisations affichent leur progression et leur résultat. Les 100 derniers comptes rendus chiffrés sont conservés localement si le Trousseau et le stockage sont disponibles. Voir [les règles de récupération et de transfert des clés](SECURITE.md) avant d’utiliser `eclipse --protect-results`.

Dans Sécurité, sélectionne un avertissement pour examiner les éléments concernés. Dans Docker, sélectionne le Mac ou un profil distant autorisé. Les commandes disponibles dépendent des droits et des services du système sélectionné.

## Sauvegardes et récupération

- `eclipse --snapshot` crée une copie locale chiffrée des données sélectionnées d’Éclipse. La limite est de 256 Mio et 20 000 entrées. Ce mécanisme ne sauvegarde pas tout le Mac.
- Après la première copie, lancer `eclipse --local-kit`. Choisir un fichier neuf hors de la machine et une phrase secrète unique d’au moins 16 caractères. Conserver cette phrase séparément. La perte simultanée de la clé du trousseau et du kit rend les données irrécupérables.
- `eclipse --verify-local /chemin/contents.els` contrôle une copie. Pour la restaurer, sélectionner le dossier de la copie dans le menu de récupération et choisir un dossier de destination. Examiner le résultat avant tout remplacement manuel. Les données actives restent en place.
- `eclipse --seal-file /chemin/source /chemin/destination` crée une version chiffrée d’un fichier ou d’une ancienne copie locale. L’original reste en place. `--open-local` et `--open-local-kit` déchiffrent un fichier vers un fichier neuf. Une sortie déchiffrée contient des données en clair.
- Les scripts de sauvegarde exigent le binaire natif. Leurs archives TAR compressées et chiffrées portent le suffixe `.tar.gz.els`. Le script de restauration des données Éclipse accepte aussi les anciens TAR compatibles. Un kit distant ECL5 reste distinct du kit local.

## Confidentialité

Le trousseau macOS conserve les clés de sauvegarde. Les données actives, les journaux et les rapports restent locaux et peuvent être sensibles. Les restaurations et comparaisons peuvent créer des fichiers temporaires déchiffrés. Ne jamais ajouter au dépôt des données de fonctionnement, des fichiers de récupération, des rapports de diagnostic ou des clés.

Les profils distants requièrent un hôte déjà approuvé. Vérifier son empreinte par un canal indépendant. Les transferts guidés contrôlent les chemins locaux. Une session interactive SSH ou SFTP conserve les possibilités du client OpenSSH. Les scripts intégrés s’exécutent avec les droits du compte. Les scripts importés exigent le profil macOS fourni et sont refusés si le mécanisme d’isolation est indisponible. L’outil système sandbox-exec est déprécié.

## Vérifications sans serveur distant

```sh
cargo test --locked
cargo build --locked --release
bash native-check.sh
python3 verification/execution.py
python3 verification/security-test.py
# Après compilation de l’application graphique
bash verification/signature.sh
```

Ces essais utilisent des données synthétiques. Les tests de confinement requièrent un terminal macOS autorisant la création d’un bac à sable. Ils ne valident pas le trousseau ou Touch ID du compte.
