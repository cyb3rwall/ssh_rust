use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::Argon2;
use clap::Parser;
use color_eyre::eyre::{Result, WrapErr};
use ed25519_dalek::{Signature, Verifier};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json;
use ssh_keys::openssh::parse_public_key;
use ssh_keys::PublicKey;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;

// stockage des user infos
#[derive(Serialize, Deserialize)]
struct UserHash {
    username: String,
    hash: String,
}
type Users = HashMap<String, String>; // username -> hashed password

// stockage des clé publiques
#[derive(Serialize, Deserialize)]
struct UserKey {
    username: String,
    hash: String,
}
type Keys = HashMap<String, String>; // username -> key

// parsing des args
#[derive(Parser, Debug)]
#[command(
    version,
    about,
    long_about = "Serveur SSH. @zizou_christ x @revolutionnaire_corse"
)]
struct Arg {
    /// port sur lequel lancer le serveur
    #[arg(default_value_t = 1234)] // default port: 1234
    port: usize,
}

/// verifie si le username et le mdp sont bons
fn verify_credentials(username: &str, password: &str) -> bool {
    // charger le fichier shadow
    let shadow_path = "server_dir/shadow";
    let content = fs::read_to_string(shadow_path).unwrap(); // todo changer ça en vrai error handle
    let users: Users = serde_json::from_str(&content).unwrap();

    // verif
    if let Some(hash) = users.get(username) {
        let parsed_hash = PasswordHash::new(hash).unwrap();
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok()
    } else {
        false
    }
}

fn authenticate(recieved_string: &str, mut stream: &TcpStream) -> bool {
    // get the info
    let parts: Vec<&str> = recieved_string.split(':').collect();
    if parts.len() != 2 {
        stream.write_all(b"wrong password\n").ok();
        println!("Format invalide : {}", recieved_string);
        return false;
    }
    let username = parts[0];
    let hash = parts[1];

    if hash == "connect with a key you stupid shit" {
        // auth with key

        // generate the chall
        let mut rng = rand::thread_rng();
        let mut challenge = [0_u8; 64];
        rng.fill(&mut challenge);

        // we send it to the user
        stream.write_all(&challenge).ok();

        // we recieve the signature
        let mut signed_challenge = [0; 64];
        let _ = stream.read(&mut signed_challenge).ok();
        let signed_challenge = Signature::from_bytes(&signed_challenge);

        // now we check the signature
        let public_keys_path = "server_dir/authorized_keys";
        let content = fs::read_to_string(public_keys_path).unwrap(); // todo changer ça en vrai error handle
        let keys: Keys = serde_json::from_str(&content).unwrap();
        if let Some(key) = keys.get(username) {
            let public_key = parse_public_key(key).unwrap();
            if let PublicKey::Ed25519(data) = public_key {
                let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&data).unwrap();
                return verifying_key.verify(&challenge, &signed_challenge).is_ok();
            }
        } else {
            return false;
        }
    } else {
        // auth with password
        if !verify_credentials(username, hash) {
            stream.write_all(b"mauvais mot de passe\n").ok();
            println!("Échec d'authentification : {}", username);
            return false;
        }
    }
    true
}

/// gerer connexion client
fn handle_client(mut stream: TcpStream) -> Result<()> {
    let mut commands: Vec<String> = vec![];
    let mut env_vars: HashMap<String, String> = HashMap::new();

    let peer_addr = stream
        .peer_addr()
        .wrap_err("Impossible d'obtenir l'adresse du client")?;
    println!("Nouvelle connexion de {}", peer_addr);

    // lire le message initial
    let mut buffer = [0; 512];
    let n = stream
        .read(&mut buffer)
        .wrap_err("Erreur de lecture du message initial")?;

    if n == 0 {
        println!("Client déconnecté : {}", peer_addr);
        return Ok(());
    }

    let received = String::from_utf8_lossy(&buffer[..n]).trim().to_string();

    if !authenticate(&received, &stream) {
        println!("Client {} n'as pas pu se connecter", peer_addr);
        return Ok(());
    }

    let parts: Vec<&str> = received.split(':').collect();
    let username = parts[0];

    env_vars.insert("USER".into(), username.into());
    env_vars.insert(
        "PWD".into(),
        env::current_dir().unwrap().to_string_lossy().into(),
    );
    env_vars.insert("OLDPWD".into(), "".into());

    println!("Authentification réussie : {}", username);
    stream.write_all(b"authentication successful\n").ok();

    // traitement
    let mut reader = BufReader::new(stream.try_clone()?);
    loop {
        let mut buffer = String::new();
        let n = reader.read_line(&mut buffer)?;

        if n == 0 {
            println!("Client déconnecté : {}", peer_addr);
            break;
        }

        let received = buffer.trim();
        println!("Reçu : {}", received);

        // ajouter a l'history
        commands.push(received.to_string());

        match received {
            "env" => {
                let mut response = String::new();
                for (k, v) in &env_vars {
                    response.push_str(&format!("{}={}\n", k, v));
                }
                stream.write_all(response.as_bytes()).ok();
            }
            cmd if cmd.starts_with("export ") => {
                if let Some((k, v)) = cmd[7..].split_once('=') {
                    let k = k.trim();
                    let v = v.trim();

                    // vars protégées
                    let protected_vars = ["USER", "PWD", "OLDPWD"]; // CybEr SicuRiTy
                    if protected_vars.contains(&k) {
                        stream
                            .write_all(b"Cette variable ne peut pas etre modifiee.\n")
                            .ok();
                    } else {
                        env_vars.insert(k.into(), v.into());
                        stream
                            .write_all(b"Variable d'environnement modifiee\n")
                            .ok();
                    }
                } else {
                    stream
                        .write_all(b"Format invalide. Utiliser export VAR=val\n")
                        .ok();
                }
            }

            "ls" => {
                match list_files(env_vars.get("PWD")) {
                    Ok(file_list) => stream.write_all(file_list.as_bytes()).ok(),
                    Err(e) => {
                        let msg = format!("Erreur ls: {}\n", e);
                        stream.write_all(msg.as_bytes()).ok()
                    }
                };
            }

            "pwd" => {
                match env_vars.get("PWD") {
                    Some(dir) => stream.write_all(format!("{}\n", dir).as_bytes()).ok(),
                    None => stream.write_all(b"(variable PWD non definie)\n").ok(),
                };
            }

            "history" => {
                match commands.len() {
                    0 => stream.write_all(b"(Historique des cmds vide !)\n").ok(),
                    _ => {
                        let mut commands_string = String::new();
                        for entry in &commands {
                            commands_string.push_str(&format!("{}\n", entry));
                        }
                        stream.write_all(commands_string.as_bytes()).ok()
                    }
                };
            }
            cmd if cmd.starts_with("cd ") => {
                let path = cmd[3..].trim();
                match change_directory(path, &mut env_vars) {
                    Ok(_) => stream.write_all(b"Repertoire changed\n").ok(),
                    Err(e) => {
                        let msg = format!("Erreur cd: {}\n", e);
                        stream.write_all(msg.as_bytes()).ok()
                    }
                };
            }
            "quit" | "exit" | "q" => {
                println!("Déconnexion demandée.");
                break;
            }
            _ => {
                let msg = format!("Commande inconnue : {}\n", received);
                stream.write_all(msg.as_bytes()).ok();
            }
        }
    }

    Ok(())
}

/// change repertoire courant
fn change_directory(path: &str, env_vars: &mut HashMap<String, String>) -> Result<(), String> {
    let current_pwd = env_vars.get("PWD").cloned().unwrap_or_else(|| ".".into());
    let target_path = Path::new(&current_pwd).join(path);

    if !target_path.exists() {
        return Err(format!("Le chemin n'existe pas: {}", target_path.display()));
    }

    if !target_path.is_dir() {
        return Err(format!(
            "Ce n'est pas un répertoire: {}",
            target_path.display()
        ));
    }

    let new_abs_path = fs::canonicalize(&target_path)
        .map_err(|e| format!("Impossible de résoudre le chemin: {}", e))?;

    env_vars.insert("OLDPWD".into(), current_pwd);
    env_vars.insert("PWD".into(), new_abs_path.to_string_lossy().into());

    Ok(())
}

/// explicite :)
fn list_files(pwd: Option<&String>) -> Result<String, String> {
    let default = ".".to_string();
    let path_str = pwd.unwrap_or(&default);
    let path = Path::new(path_str);

    let entries = fs::read_dir(path).map_err(|e| e.to_string())?;
    let mut file_list = String::new();

    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        file_list.push_str(&format!("{}\n", file_name));
    }

    Ok(file_list)
}

fn main() -> Result<()> {
    color_eyre::install()?;

    // parse CLA
    let args = Arg::parse();

    // demmarer serveur
    let address = format!("{}:{}", "localhost", args.port);
    let listener = TcpListener::bind(&address)
        .wrap_err("Impossible de lier le socket TCP sur le port choisi")?;

    println!(
        "Serveur démarré sur {}. En attente de connexions...",
        address
    );

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let peer = stream
                    .peer_addr()
                    .wrap_err("Impossible d'obtenir l'adresse du client")?;
                println!("Nouvelle connexion : {}", peer);

                thread::spawn(move || {
                    if let Err(e) = handle_client(stream) {
                        eprintln!("Erreur lors du traitement du client : {:#}", e);
                    }
                });
            }
            Err(e) => {
                eprintln!("Erreur lors de l'acceptation d'une connexion : {}", e);
            }
        }
    }
    Ok(())
}
