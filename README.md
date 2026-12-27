# Éclipse pour macOS

Éclipse est une console d’administration en Rust. Elle regroupe les mesures du Mac, les alertes, les sauvegardes chiffrées, les tâches locales et la gestion facultative de machines distantes via OpenSSH.

## Démarrage

Utiliser une version récente de macOS, Rust stable avec Cargo, les outils de ligne de commande Xcode, Perl et Make. La première compilation télécharge les dépendances épinglées dans Cargo.lock et construit OpenSSL. Lancer les commandes depuis la racine du projet, sans sudo.

```sh
cargo run --locked --release
```

Les flèches affichent les catégories. Entrée ouvre la sélection, Ctrl+P lance la recherche, Échap revient en arrière et 0 quitte l’accueil. Les opérations sensibles nécessitent Touch ID. Les machines distantes sont facultatives.

Pour installer la commande utilisateur dans Zsh, exécuter `bash install-eclipse.sh` puis ouvrir un nouveau terminal et saisir `eclipse`. L’installateur compile le binaire, exécute les tests et ajuste le PATH dans le profil Zsh. La commande `bash install-eclipse.sh --rollback` restaure la version précédente si elle existe. La commande `bash install-eclipse.sh --uninstall` retire le lanceur et conserve les données.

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
./target/release/eclipse --snapshot-test
./target/release/eclipse --restore-test
```

Ces essais utilisent des données synthétiques. Les tests de confinement requièrent un terminal macOS autorisant la création d’un bac à sable. Ils ne valident pas le trousseau ou Touch ID du compte.
