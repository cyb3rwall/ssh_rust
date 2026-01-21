use argon2::password_hash::rand_core::OsRng;
use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2,
};
use color_eyre::eyre::{eyre, Result, WrapErr};
use rpassword::prompt_password;
use serde_json::{self};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

type Users = HashMap<String, String>;

fn main() -> Result<()> {
    color_eyre::install()?;

    // lecture usernam
    print!("username: ");
    io::stdout().flush()?; // flush explicite pour afficher le prompt
    let mut username = String::new();
    io::stdin().read_line(&mut username)?;
    let username = username.trim();

    // lecture mdp
    let password = prompt_password("password: ")?;
    let confirm = prompt_password("confirm password: ")?;

    if password != confirm {
        return Err(eyre!("Les mots de passe ne correspondent pas."));
    }

    // calculer hash
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| eyre!("Échec du hash du mot de passe: {}", e))?
        .to_string();

    // tout mettre dans le shadow
    let shadow_path = Path::new("server_dir/shadow");
    let mut users: Users = if shadow_path.exists() {
        let content =
            fs::read_to_string(shadow_path).wrap_err("Échec de la lecture du fichier shadow")?;
        serde_json::from_str(&content).unwrap_or_else(|_| HashMap::new())
    } else {
        HashMap::new()
    };
    users.insert(username.to_string(), password_hash);

    // sauvgarder le resultat
    let json =
        serde_json::to_string_pretty(&users).wrap_err("Erreur lors de la sérialisation JSON")?;
    fs::create_dir_all("server_dir")?;
    fs::write(shadow_path, json).wrap_err("Erreur lors de l'écriture du fichier shadow")?;

    println!("Utilisateur '{}' ajouté/modifié avec succès.", username);

    Ok(())
}
