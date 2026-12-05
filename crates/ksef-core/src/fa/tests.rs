use super::*;

/// A synthetic FA(3) correction invoice with the fields the parser reads, plus noise it must skip.
pub(crate) const FA3_KOR: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Faktura xmlns="http://crd.gov.pl/wzor/2025/06/25/13775/" xmlns:x="urn:example:other">
  <Naglowek>
    <KodFormularza kodSystemowy="FA (3)" wersjaSchemy="1-0E">FA</KodFormularza>
    <WariantFormularza>3</WariantFormularza>
  </Naglowek>
  <Podmiot1>
    <DaneIdentyfikacyjne><NIP>5265877635</NIP><Nazwa>Sprzedawca &amp; Syn sp. z o.o.</Nazwa></DaneIdentyfikacyjne>
    <Adres><KodKraju>PL</KodKraju><AdresL1>ul. Testowa 1</AdresL1></Adres>
  </Podmiot1>
  <Podmiot2>
    <DaneIdentyfikacyjne><KodUE>DE</KodUE><NrVatUE>123456789</NrVatUE><Nazwa>Käufer GmbH</Nazwa></DaneIdentyfikacyjne>
    <Adres><KodKraju>DE</KodKraju></Adres>
  </Podmiot2>
  <Podmiot3>
    <DaneIdentyfikacyjne><IDWew>6772381519-00001</IDWew><Nazwa>Oddział</Nazwa></DaneIdentyfikacyjne>
    <Rola>2</Rola>
  </Podmiot3>
  <Podmiot3>
    <DaneIdentyfikacyjne><BrakID>1</BrakID><Nazwa>Ktoś</Nazwa></DaneIdentyfikacyjne>
    <RolaInna>1</RolaInna><OpisRoli>Pośrednik</OpisRoli>
  </Podmiot3>
  <Fa>
    <KodWaluty>PLN</KodWaluty>
    <P_1>2026-11-03</P_1>
    <P_2> FV/KOR/11/2026 </P_2>
    <P_13_1>1000.10</P_13_1>
    <P_14_1>230.00</P_14_1>
    <P_13_7>0.00</P_13_7>
    <x:P_13_9>999</x:P_13_9>
    <P_15>1230.10</P_15>
    <RodzajFaktury>KOR</RodzajFaktury>
    <PrzyczynaKorekty>Błędna cena</PrzyczynaKorekty>
    <TypKorekty>2</TypKorekty>
    <DaneFaKorygowanej>
      <DataWystFaKorygowanej>2026-10-30</DataWystFaKorygowanej>
      <NrFaKorygowanej>FV/10/2026</NrFaKorygowanej>
      <NrKSeF>1</NrKSeF>
      <NrKSeFFaKorygowanej>5265877635-20261030-0100001AF629-AF</NrKSeFFaKorygowanej>
    </DaneFaKorygowanej>
    <FaWiersz><NrWierszaFa>1</NrWierszaFa><P_7>Usługa A</P_7><P_8A>szt.</P_8A><P_8B>2</P_8B><P_9A>500.05</P_9A><P_11>1000.10</P_11><P_12>23</P_12></FaWiersz>
    <FaWiersz><NrWierszaFa>2</NrWierszaFa><P_7>Usługa B</P_7><P_11A>0.00</P_11A><P_12>zw</P_12><StanPrzed>1</StanPrzed></FaWiersz>
    <Platnosc>
      <Zaplacono>1</Zaplacono>
      <DataZaplaty>2026-11-04</DataZaplaty>
      <TerminPlatnosci><Termin>2026-11-17</Termin></TerminPlatnosci>
      <TerminPlatnosci><Termin>2026-12-17</Termin></TerminPlatnosci>
      <FormaPlatnosci>6</FormaPlatnosci>
      <RachunekBankowy><NrRB>PL61109010140000071219812874</NrRB></RachunekBankowy>
      <RachunekBankowyFaktora><NrRB>PL27114020040000300201355387</NrRB></RachunekBankowyFaktora>
    </Platnosc>
  </Fa>
</Faktura>
"#;

/// A minimal FA(3) invoice with `n` line items and the given issue date and number.
pub(crate) fn fa3_minimal(issue_date: &str, number: &str, lines: usize) -> String {
    let rows: String = (1..=lines)
        .map(|i| format!("<FaWiersz><NrWierszaFa>{i}</NrWierszaFa><P_7>Item {i}</P_7></FaWiersz>"))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Faktura xmlns="{NS_FA3}"><Naglowek><KodFormularza kodSystemowy="FA (3)" wersjaSchemy="1-0E">FA</KodFormularza></Naglowek><Podmiot1><DaneIdentyfikacyjne><NIP>5265877635</NIP><Nazwa>Seller</Nazwa></DaneIdentyfikacyjne></Podmiot1><Podmiot2><DaneIdentyfikacyjne><NIP>6772381519</NIP><Nazwa>Buyer</Nazwa></DaneIdentyfikacyjne></Podmiot2><Fa><KodWaluty>PLN</KodWaluty><P_1>{issue_date}</P_1><P_2>{number}</P_2><P_15>123.00</P_15><RodzajFaktury>VAT</RodzajFaktury>{rows}</Fa></Faktura>"#
    )
}

#[test]
fn parses_key_fields_of_a_correction() {
    let inv = parse(FA3_KOR.as_bytes(), false).expect("parse");
    assert_eq!(inv.schema, Schema::Fa3);
    assert_eq!(inv.issue_date.as_deref(), Some("2026-11-03"));
    assert_eq!(inv.number.as_deref(), Some("FV/KOR/11/2026"), "trimmed");
    assert_eq!(inv.kind.as_deref(), Some("KOR"));
    assert_eq!(inv.currency.as_deref(), Some("PLN"));
    // Amounts keep their text (`1000.10`, not `1000.1`); the foreign-namespace element is ignored.
    let amounts: Vec<(&str, &str)> = inv
        .amounts
        .iter()
        .map(|a| (a.field.as_str(), a.value.as_str()))
        .collect();
    assert_eq!(
        amounts,
        [
            ("P_13_1", "1000.10"),
            ("P_14_1", "230.00"),
            ("P_13_7", "0.00")
        ]
    );
    assert_eq!(inv.gross_total.as_deref(), Some("1230.10"));

    let seller = inv.seller.expect("seller");
    assert_eq!(
        seller.id,
        Some(PartyId::Nip {
            value: "5265877635".into()
        })
    );
    assert_eq!(seller.name.as_deref(), Some("Sprzedawca & Syn sp. z o.o."));
    assert_eq!(seller.country.as_deref(), Some("PL"));
    let buyer = inv.buyer.expect("buyer");
    assert_eq!(
        buyer.id,
        Some(PartyId::VatUe {
            country_code: "DE".into(),
            value: "123456789".into()
        })
    );
    assert_eq!(inv.third_parties.len(), 2);
    assert_eq!(
        inv.third_parties[0].party.id,
        Some(PartyId::InternalId {
            value: "6772381519-00001".into()
        })
    );
    assert_eq!(inv.third_parties[0].role.as_deref(), Some("2"));
    assert_eq!(inv.third_parties[1].party.id, Some(PartyId::None));
    assert_eq!(
        inv.third_parties[1].role_description.as_deref(),
        Some("Pośrednik")
    );

    let pay = inv.payment.expect("payment");
    assert!(pay.paid);
    assert_eq!(pay.paid_on.as_deref(), Some("2026-11-04"));
    assert_eq!(pay.due_dates, ["2026-11-17", "2026-12-17"]);
    assert_eq!(pay.forms, ["6"]);
    assert_eq!(pay.bank_accounts, ["PL61109010140000071219812874"]);
    assert_eq!(pay.factor_bank_accounts, ["PL27114020040000300201355387"]);

    let kor = inv.correction.expect("correction");
    assert_eq!(kor.reason.as_deref(), Some("Błędna cena"));
    assert_eq!(kor.kind.as_deref(), Some("2"));
    assert_eq!(
        kor.corrected,
        [CorrectedInvoice {
            issue_date: Some("2026-10-30".into()),
            number: Some("FV/10/2026".into()),
            ksef_number: Some("5265877635-20261030-0100001AF629-AF".into()),
        }]
    );

    assert_eq!(inv.line_count, 2);
    assert!(inv.lines.is_none(), "lines only on request");
}

#[test]
fn lines_on_request_and_capped() {
    let inv = parse(FA3_KOR.as_bytes(), true).expect("parse");
    let lines = inv.lines.expect("lines");
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        Line {
            number: Some("1".into()),
            name: Some("Usługa A".into()),
            unit: Some("szt.".into()),
            quantity: Some("2".into()),
            unit_net_price: Some("500.05".into()),
            net_value: Some("1000.10".into()),
            gross_value: None,
            vat_rate: Some("23".into()),
            before_correction: false,
        }
    );
    assert_eq!(lines[1].gross_value.as_deref(), Some("0.00"));
    assert!(lines[1].before_correction);
    assert!(!inv.lines_truncated);

    let big = fa3_minimal("2026-11-01", "FV/1", MAX_LINES + 5);
    let inv = parse(big.as_bytes(), true).expect("parse");
    assert_eq!(inv.line_count, MAX_LINES + 5);
    assert_eq!(inv.lines.expect("lines").len(), MAX_LINES);
    assert!(inv.lines_truncated);
}

#[test]
fn accepts_fa2_and_a_bom() {
    let fa2 = fa3_minimal("2025-12-01", "FV/2", 0).replace(NS_FA3, NS_FA2);
    let inv = parse(fa2.as_bytes(), false).expect("parse FA(2)");
    assert_eq!(inv.schema, Schema::Fa2);
    assert!(inv.correction.is_none());
    assert!(inv.payment.is_none());

    let bom = format!("\u{feff}{}", fa3_minimal("2026-11-01", "FV/3", 1));
    assert_eq!(
        parse(bom.as_bytes(), false)
            .expect("parse with BOM")
            .number
            .as_deref(),
        Some("FV/3")
    );
}

#[test]
fn rejects_other_documents() {
    let other_ns = fa3_minimal("2026-11-01", "FV/1", 0).replace(NS_FA3, "urn:example:fake");
    assert!(matches!(
        parse(other_ns.as_bytes(), false),
        Err(FaError::UnsupportedSchema(_))
    ));
    let no_ns = "<Faktura><Fa><P_2>X</P_2></Fa></Faktura>";
    assert!(matches!(
        parse(no_ns.as_bytes(), false),
        Err(FaError::UnsupportedSchema(_))
    ));
    let dtd = format!(
        r#"<?xml version="1.0"?><!DOCTYPE Faktura [<!ENTITY a "aaaa">]><Faktura xmlns="{NS_FA3}"><Fa><P_2>&a;</P_2></Fa></Faktura>"#
    );
    assert!(matches!(parse(dtd.as_bytes(), false), Err(FaError::Xml(_))));
    assert!(matches!(parse(b"<Faktura", false), Err(FaError::Xml(_))));
    assert!(matches!(
        parse(&[0x3c, 0xff, 0xfe], false),
        Err(FaError::NotUtf8)
    ));
    let huge = vec![b' '; MAX_XML + 1];
    assert!(matches!(parse(&huge, false), Err(FaError::TooLarge(_))));
}

#[test]
fn form_code_check() {
    let inv = parse(FA3_KOR.as_bytes(), false).expect("parse");
    check_form(&inv, "FA (3)").expect("same");
    check_form(&inv, "fa(3)").expect("whitespace and case ignored");
    assert!(matches!(
        check_form(&inv, "FA (2)"),
        Err(FaError::FormMismatch { .. })
    ));
    assert!(is_supported_form("FA (3)"));
    assert!(is_supported_form("FA (2)"));
    assert!(!is_supported_form("PEF (3)"));
    assert!(!is_supported_form("FA_RR (1)"));
}

#[test]
fn serialises_with_stable_names() {
    let inv = parse(FA3_KOR.as_bytes(), false).expect("parse");
    let v = serde_json::to_value(&inv).expect("json");
    assert_eq!(v["schema"], "FA (3)");
    assert_eq!(v["buyer"]["id"]["type"], "vat_ue");
    assert_eq!(v["third_parties"][0]["role"], "2");
    assert_eq!(v["third_parties"][0]["name"], "Oddział", "party flattened");
    assert!(v.get("lines").is_none());
    assert!(v.get("lines_truncated").is_none());
}
