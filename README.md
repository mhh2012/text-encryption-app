# Messagerie chiffrée

La version web est publiée sur <https://mhh2012.github.io/text-encryption-app/>.
Elle permet de créer des salons chiffrés avec historique persistant. Le texte et
le pseudo sont chiffrés dans le navigateur avec AES-GCM et PBKDF2-SHA-256 avant
d'être envoyés à Supabase.

## Activer les salons

1. Crée un projet sur [Supabase](https://supabase.com/dashboard).
2. Dans l'éditeur SQL Supabase, exécute [`supabase/schema.sql`](./supabase/schema.sql).
3. Vérifie que les canaux Realtime publics sont autorisés pour le projet.
4. Ouvre l'application web, puis renseigne l'URL du projet et sa clé
   **publishable**  sb_publishable_p6SxHuGajPkwbSKq_5mQYw_WG00viUG. Tous les participants doivent utiliser le même projet.
5. Choisis un pseudo et une phrase secrète d'au moins 16 caractères. Crée un
   salon, puis partage son code et sa phrase secrète séparément avec tes invités.

N'utilise jamais de clé `secret` ou `service_role` dans l'application. La clé
publishable est publique; l'accès à l'historique est contrôlé par les règles
RLS et un jeton dérivé de la phrase secrète, envoyé à Supabase dans un en-tête
HTTP (jamais dans l'URL). La configuration Supabase est enregistrée dans le
stockage local du navigateur. La phrase secrète n'est pas enregistrée localement.

### Limites et données visibles par Supabase

Supabase conserve le code du salon, les horodatages, un vérificateur dérivé de
la phrase secrète et les messages chiffrés.
Le texte et le pseudo sont déchiffrables uniquement avec la phrase secrète.
Les salons Realtime utilisent des diffusions publiques : une personne qui
connaît le code du salon peut observer des données chiffrées et envoyer des
diffusions, mais elle ne peut pas lire l'historique persistant ni déchiffrer
les messages sans la phrase secrète. Toute personne ayant le code et la phrase
secrète peut lire et écrire dans le salon, et choisir n'importe quel pseudo.
Il n'y a pas de comptes, de vérification d'identité ou de protection anti-abus;
ce prototype convient à de petits groupes de confiance, pas aux échanges à haut
risque. L'interface affiche les 100 messages les plus récents; l'historique
stocké dans Supabase n'est pas automatiquement supprimé.

Perdre la phrase secrète signifie perdre l'accès aux messages. Utilise une
phrase longue et unique, et ne la partage pas dans le même canal que le code.

## Application de bureau

Le dépôt contient aussi une application Tkinter. Sous Windows, lance :

```powershell
python -m pip install -r requirements.txt
python my_project.py
```

Les applications web et bureau sont compatibles avec les messages chiffrés au
format `v2`. L'application de bureau peut aussi déchiffrer l'ancien format
`v1`; la version web ne le peut pas.

## Tests

```powershell
python -m unittest -v
node --test tests/test_web_crypto.mjs
```
