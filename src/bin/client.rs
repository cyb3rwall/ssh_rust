use clap::{Args, Parser};
use color_eyre::eyre::{bail, Ok, Result, WrapErr};
use ed25519_dalek::Signer;
use rpassword;
use ssh_keys::openssh::parse_private_key;
use ssh_keys::PrivateKey;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::TcpStream; // error handling

#[derive(Parser, Debug)]
#[command(
    version,
    about,
    long_about = "Client SSH. @zizou_christ x @revolutionnaire_corse"
)]
struct Arg {
    /// ip du serveur ssh ou se connecter
    ip: String,

    /// port d'ecoute du serveur
    port: usize,

    /// utilisateur avec lequel on veut se connecter
    user: String,

    /// methode d'authentification
    #[command(flatten)]
    auth: AuthMethod,
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
struct AuthMethod {
    /// connexion avec mot de passe
    #[arg(short, action = clap::ArgAction::SetTrue)]
    password: bool,

    /// connection avec clé privée
    #[arg(short)]
    key: Option<String>,
}

/// gestion authentification par mot de passe
fn authenticate_with_password(username: &str, stream: &mut TcpStream) -> Result<()> {
    // prompt pour mdp
    let password_prompt = format!("Password for \"{}\": ", username);
    let password = rpassword::prompt_password(password_prompt)
        .wrap_err("Erreur lors de la saisie du mot de passe")?;

    // envoi identifiants
    let message = format!("{}:{}", username, password);
    stream
        .write_all(message.as_bytes())
        .wrap_err("Erreur lors de l'envoi des identifiants au serveur")?;

    // reponse du serveur
    let mut buffer = [0; 512];
    let n = stream
        .read(&mut buffer)
        .wrap_err("Erreur lors de la lecture de la réponse du serveur")?;

    let response = String::from_utf8_lossy(&buffer[..n]).trim().to_string();

    if response == "authentication successful" {
        println!("Authentification réussie !");
        Ok(())
    } else {
        bail!("Erreur d'authentification : {}", response);
    }
}

/// gestion authentification par mot de passe
fn authenticate_with_key(username: &str, stream: &mut TcpStream, key_path: &str) -> Result<()> {
    // envoi token
    let message = format!("{}:{}", username, "connect with a key you stupid shit");
    stream
        .write_all(message.as_bytes())
        .wrap_err("Erreur lors de l'envoi des identifiants au serveur")?;

    // on reçoit le chall
    let mut challenge = [0; 64];
    let _ = stream
        .read(&mut challenge)
        .wrap_err("Erreur lors de la lecture de la réponse du serveur")?;

    // on le signe
    let content = fs::read_to_string(key_path).wrap_err("unable to open the file"); // todo changer ça en vrai error handle
    let key = parse_private_key(&content.unwrap())?;
    if let PrivateKey::Ed25519(data) = key[0] {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&data[..32].try_into()?);
        let signature = signing_key.sign(&challenge);

        // now we send it
        stream.write_all(&signature.to_bytes()).ok();

        let mut buffer = [0; 512];
        let n = stream
            .read(&mut buffer)
            .wrap_err("Erreur lors de la lecture de la réponse du serveur")?;

        let response = String::from_utf8_lossy(&buffer[..n]).trim().to_string();

        if response == "authentication successful" {
            println!("Authentification réussie !");
        } else {
            bail!("Erreur d'authentification : {}", response);
        }
    }
    Ok(())
}
fn main() -> Result<()> {
    color_eyre::install()?; // initialise la gestion d'erreurs enrichie

    // analyse des arguments en ligne de commande
    let args = Arg::parse();

    // connexion au serveur
    let address = format!("{}:{}", args.ip, args.port);
    let mut stream = TcpStream::connect(&address)
        .wrap_err_with(|| format!("Impossible de se connecter au serveur à {}", address))?;

    // authentification
    if args.auth.password {
        authenticate_with_password(&args.user, &mut stream)
            .wrap_err("Échec de l'authentification avec mot de passe")?;
    } else {
        authenticate_with_key(&args.user, &mut stream, &args.auth.key.unwrap())
            .wrap_err("Échec de l'authentification avec clé")?;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    loop {
        // prompt
        print!("> ");
        stdout.flush().wrap_err("Erreur lors du flush du prompt")?;

        let mut input = String::new();
        stdin
            .lock()
            .read_line(&mut input)
            .wrap_err("Erreur lors de la lecture depuis l'entrée standard")?;
        let message = input.trim_end(); // supprime les \n/\r\n éventuels

        if message.eq_ignore_ascii_case("quit")
            || message.eq_ignore_ascii_case("exit")
            || message.eq_ignore_ascii_case("q")
        {
            println!("Déconnexion...");
            break;
        }

        // envoie du message
        stream
            .write_all(format!("{}\n", message).as_bytes())
            .wrap_err("Erreur lors de l'envoi du message")?;

        stream.flush().wrap_err("Erreur lors du flush du message")?;

        // réponse du serveur
        let mut buffer = [0; 512];
        let n = stream
            .read(&mut buffer)
            .wrap_err("Erreur de lecture de la réponse du serveur")?;

        if n == 0 {
            println!("Le serveur a fermé la connexion.");
            break;
        }

        let response = String::from_utf8_lossy(&buffer[..n]);
        println!("{}", response);
    }

    Ok(())
}
