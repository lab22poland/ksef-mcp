use super::*;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};

/// Test-only fixtures (see `testdata/xades/README.md`): self-signed seal certificates for the
/// fictitious NIP 1111111111 and keys encrypted like Aplikacja Podatnika does.
const EC_CRT: &[u8] = include_bytes!("../../testdata/xades/ec.crt");
const EC_KEY: &[u8] = include_bytes!("../../testdata/xades/ec.key");
const RSA_CRT: &[u8] = include_bytes!("../../testdata/xades/rsa.crt");
const RSA_KEY: &[u8] = include_bytes!("../../testdata/xades/rsa.key");
const PASSWORD: &str = "test-password-123";
const CHALLENGE: &str = "20261205-CR-2FDC223000-C2BFC98A9C-4E";

fn password() -> SecretString {
    SecretString::new(PASSWORD.to_owned())
}

fn load(crt: &[u8], key: &[u8]) -> Result<XadesCredential, XadesError> {
    XadesCredential::from_pem(
        crt,
        Path::new("test.crt"),
        key,
        Path::new("test.key"),
        &password(),
    )
}

fn request(allowed_ip: Option<Ipv4Addr>) -> AuthTokenRequest<'static> {
    AuthTokenRequest {
        challenge: CHALLENGE,
        nip: "1111111111",
        subject_identifier: SubjectIdentifier::CertificateSubject,
        allowed_ip,
    }
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    let a = s.find(start).expect("start tag");
    let b = s[a..].find(end).expect("end tag") + a + end.len();
    &s[a..b]
}

fn tag_text<'a>(s: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let a = s.find(&open).expect("tag") + open.len();
    let b = s[a..].find(&close).expect("close") + a;
    &s[a..b]
}

#[test]
fn loads_ec_and_rsa_credentials() {
    let ec = load(EC_CRT, EC_KEY).expect("EC loads");
    assert_eq!(ec.key_algorithm(), "EC P-256");
    assert_eq!(ec.serial, "20988295479420645121"); // 0x0123456789ABCDEF01
    assert!(
        ec.subject().contains("2.5.4.97=#0c10564154504c2d"),
        "{}",
        ec.subject()
    );
    assert_eq!(ec.subject(), ec.issuer(), "self-signed");
    assert_eq!(ec.fingerprint().len(), 64);
    assert!(ec.not_before() < ec.not_after());

    let rsa = load(RSA_CRT, RSA_KEY).expect("RSA loads");
    assert_eq!(rsa.key_algorithm(), "RSA 2048");
}

#[test]
fn issuer_is_rfc4514() {
    let ec = load(EC_CRT, EC_KEY).expect("EC loads");
    // RFC 4514 lists the RDNs in reverse order of the DER encoding, and writes attribute types
    // without a registered short name (organizationIdentifier) as the dotted OID with the
    // DER-encoded value in hex (§2.4).
    assert_eq!(
        ec.issuer(),
        "C=PL,2.5.4.97=#0c10564154504c2d31313131313131313131,O=Test Company,CN=Test Seal ec"
    );
}

#[test]
fn rejects_wrong_password_plain_keys_and_mismatches() {
    let wrong = XadesCredential::from_pem(
        EC_CRT,
        Path::new("c"),
        EC_KEY,
        Path::new("k"),
        &SecretString::new("not-the-password".into()),
    )
    .expect_err("wrong password");
    assert!(matches!(wrong, XadesError::Decrypt(_)), "{wrong}");

    let plain = load(EC_CRT, EC_CRT).expect_err("a certificate is not a key");
    assert!(matches!(plain, XadesError::NotEncryptedKey(_)), "{plain}");

    let mismatch = load(EC_CRT, RSA_KEY).expect_err("RSA key with EC certificate");
    assert!(
        matches!(mismatch, XadesError::KeyMismatch { .. }),
        "{mismatch}"
    );

    let bad = load(b"not a certificate", EC_KEY).expect_err("bad certificate");
    assert!(matches!(bad, XadesError::BadCertificate { .. }), "{bad}");
}

#[test]
fn debug_and_errors_never_show_the_password() {
    let ec = load(EC_CRT, EC_KEY).expect("EC loads");
    let shown = format!("{ec:?}");
    assert!(!shown.contains(PASSWORD), "{shown}");
    assert!(shown.contains("EC P-256"));
    let err = XadesCredential::from_pem(
        EC_CRT,
        Path::new("c"),
        EC_KEY,
        Path::new("k"),
        &SecretString::new("canary-password-value".into()),
    )
    .expect_err("wrong password");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("canary"), "{shown}");
}

#[test]
fn decimal_serial_numbers() {
    assert_eq!(decimal(&[]), "0");
    assert_eq!(decimal(&[0]), "0");
    assert_eq!(decimal(&[0, 0xff]), "255");
    assert_eq!(decimal(&[1, 0]), "256");
    assert_eq!(
        decimal(&[0xff; 16]),
        "340282366920938463463374607431768211455"
    );
}

#[test]
fn canonical_form_rules() {
    let tree = auth_element("Root")
        .child(auth_element("A").text("x & <y> \r \"z\""))
        .child(
            ds("Sig")
                .attr("URI", "")
                .attr("Id", "a\"b\t<")
                .child(ds("Inner").child(xades("P").child(ds("Leaf")))),
        );
    assert_eq!(
        tree.canonical(),
        concat!(
            r#"<Root xmlns="http://ksef.mf.gov.pl/auth/token/2.0">"#,
            "<A>x &amp; &lt;y&gt; &#xD; \"z\"</A>",
            r#"<ds:Sig xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="a&quot;b&#x9;&lt;" URI="">"#,
            "<ds:Inner>",
            r#"<xades:P xmlns:xades="http://uri.etsi.org/01903/v1.3.2#"><ds:Leaf></ds:Leaf></xades:P>"#,
            "</ds:Inner></ds:Sig></Root>"
        )
    );
    // As the apex of its own node set, a subtree declares the namespaces it uses.
    let leaf = xades("P").child(ds("Leaf")).child(ds("Leaf"));
    assert_eq!(
        leaf.canonical(),
        concat!(
            r#"<xades:P xmlns:xades="http://uri.etsi.org/01903/v1.3.2#">"#,
            r#"<ds:Leaf xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Leaf>"#,
            r#"<ds:Leaf xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Leaf>"#,
            "</xades:P>"
        )
    );
}

/// Checks a signed document with string operations that follow the exc-C14N rules
/// independently of the tree serialiser: digests of both references and the signature value.
fn verify(xml: &str, cert_der: &[u8], ecdsa: bool) {
    let body = xml
        .strip_prefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
        .expect("XML declaration");
    let doc = roxmltree::Document::parse(body).expect("well-formed XML");
    assert_eq!(doc.root_element().tag_name().namespace(), Some(NS_AUTH));

    // Reference 1: the document without the Signature element.
    let signature = between(body, "<ds:Signature ", "</ds:Signature>");
    let unsigned = body.replace(signature, "");
    let digests: Vec<&str> = body
        .match_indices("<ds:DigestValue>")
        .map(|(i, _)| tag_text(&body[i..], "ds:DigestValue"))
        .collect();
    assert_eq!(digests[0], sha256_b64(unsigned.as_bytes()));

    // Reference 2: SignedProperties as apex declares xades on itself and ds on each ds element.
    let props = between(
        body,
        "<xades:SignedProperties ",
        "</xades:SignedProperties>",
    )
    .replacen(
        "<xades:SignedProperties ",
        &format!("<xades:SignedProperties xmlns:xades=\"{NS_XADES}\" "),
        1,
    )
    .replace(
        "<ds:DigestMethod ",
        &format!("<ds:DigestMethod xmlns:ds=\"{NS_DS}\" "),
    )
    .replace(
        "<ds:DigestValue>",
        &format!("<ds:DigestValue xmlns:ds=\"{NS_DS}\">"),
    )
    .replace(
        "<ds:X509IssuerName>",
        &format!("<ds:X509IssuerName xmlns:ds=\"{NS_DS}\">"),
    )
    .replace(
        "<ds:X509SerialNumber>",
        &format!("<ds:X509SerialNumber xmlns:ds=\"{NS_DS}\">"),
    );
    assert_eq!(digests[1], sha256_b64(props.as_bytes()));
    // Certificate digest.
    assert_eq!(digests[2], sha256_b64(cert_der));

    // SignatureValue over SignedInfo as apex.
    let signed_info = between(body, "<ds:SignedInfo>", "</ds:SignedInfo>").replacen(
        "<ds:SignedInfo>",
        &format!("<ds:SignedInfo xmlns:ds=\"{NS_DS}\">"),
        1,
    );
    let value = B64
        .decode(tag_text(body, "ds:SignatureValue"))
        .expect("base64 signature");
    let cert = x509_cert::Certificate::from_der(cert_der).expect("certificate");
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .expect("key bytes")
        .to_vec();
    if ecdsa {
        assert_eq!(value.len(), 64, "R||S");
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &spki)
            .verify(signed_info.as_bytes(), &value)
            .expect("ECDSA signature verifies");
    } else {
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &spki)
            .verify(signed_info.as_bytes(), &value)
            .expect("RSA signature verifies");
    }
}

#[test]
fn signed_request_verifies_for_ec_and_rsa() {
    let time: jiff::Timestamp = "2026-12-05T21:59:00Z".parse().expect("time");
    for (crt, key, ecdsa) in [(EC_CRT, EC_KEY, true), (RSA_CRT, RSA_KEY, false)] {
        let cred = load(crt, key).expect("loads");
        let xml = cred
            .sign(&request(Some(Ipv4Addr::new(203, 0, 113, 7))), time)
            .expect("signs");
        verify(&xml, &cred.cert_der, ecdsa);
        assert!(xml.contains("<xades:SigningTime>2026-12-05T21:59:00Z</xades:SigningTime>"));
        assert!(xml.contains(
            "<AuthorizationPolicy><AllowedIps><Ip4Address>203.0.113.7</Ip4Address></AllowedIps></AuthorizationPolicy><ds:Signature "
        ));
        let method = if ecdsa {
            ALG_ECDSA_SHA256
        } else {
            ALG_RSA_SHA256
        };
        assert!(xml.contains(&format!("<ds:SignatureMethod Algorithm=\"{method}\">")));
    }
}

#[test]
fn request_layout_matches_the_schema_order() {
    let cred = load(EC_CRT, EC_KEY).expect("loads");
    let xml = cred
        .sign(&request(None), jiff::Timestamp::UNIX_EPOCH)
        .expect("signs");
    let body = xml.split_once('\n').expect("declaration").1;
    assert!(body.starts_with(concat!(
        r#"<AuthTokenRequest xmlns="http://ksef.mf.gov.pl/auth/token/2.0">"#,
        "<Challenge>20261205-CR-2FDC223000-C2BFC98A9C-4E</Challenge>",
        "<ContextIdentifier><Nip>1111111111</Nip></ContextIdentifier>",
        "<SubjectIdentifierType>certificateSubject</SubjectIdentifierType>",
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="Signature"><ds:SignedInfo>"#,
    )));
    assert!(!xml.contains("AuthorizationPolicy"));
    let doc = roxmltree::Document::parse(body).expect("well-formed");
    let last = doc.root_element().last_element_child().expect("children");
    assert_eq!(last.tag_name().name(), "Signature");
    assert_eq!(last.tag_name().namespace(), Some(NS_DS));
}

#[test]
fn signs_with_fingerprint_subject_identifier() {
    let cred = load(EC_CRT, EC_KEY).expect("loads");
    let mut req = request(None);
    req.subject_identifier = SubjectIdentifier::CertificateFingerprint;
    let xml = cred.sign(&req, jiff::Timestamp::UNIX_EPOCH).expect("signs");
    assert!(xml.contains("<SubjectIdentifierType>certificateFingerprint</SubjectIdentifierType>"));
}
