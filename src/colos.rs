//! Cloudflare's data centers ("colos"), as its status page lists them, and the lookup that turns
//! a city of the geolocation feed into a data center code.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::LazyLock;

use anyhow::{Context, Result, ensure};
use icu_normalizer::DecomposingNormalizerBorrowed;
use serde::{Deserialize, Serialize};

use crate::params::MIN_LISTED_COLOS;

/// One data center of the status page.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Colo {
    /// The three-letter code that the `CF-Ray` header ends with.
    pub iata: String,
    pub city: String,
    /// The country's name as the status page writes it, empty when it gives none.
    pub country: String,
}

/// The data centers, sorted and without duplicates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Colos(Vec<Colo>);

impl Colos {
    pub fn new(colos: impl IntoIterator<Item = Colo>) -> Self {
        let mut colos: Vec<Colo> = colos.into_iter().collect();
        colos.sort_unstable();
        colos.dedup();
        Self(colos)
    }

    /// From the status page's `/api/v2/components.json`. Components that are not data centers
    /// (products, regions) have no ` - (CODE)` at the end of their name and are left out.
    pub fn from_status(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Page {
            components: Vec<Component>,
        }
        #[derive(Deserialize)]
        struct Component {
            name: String,
        }
        let page: Page = serde_json::from_str(json).context("not the expected JSON")?;
        let colos = Self::new(page.components.iter().filter_map(|component| parse_name(&component.name)));
        let count = colos.0.len();
        ensure!(
            count >= MIN_LISTED_COLOS,
            "{count} data centers, fewer than the {MIN_LISTED_COLOS} a real list has"
        );
        Ok(colos)
    }

    /// From `colos.json`.
    pub fn parse(json: &str) -> Result<Self> {
        Ok(Self::new(serde_json::from_str::<Vec<Colo>>(json)?))
    }

    /// One data center per line, so that a diff shows exactly the ones that changed.
    pub fn render(&self) -> Result<String> {
        let mut out = String::from("[");
        for (index, colo) in self.0.iter().enumerate() {
            let comma = if index == 0 { "" } else { "," };
            // Writing to a String cannot fail.
            let _ = write!(out, "{comma}\n{}", serde_json::to_string(colo)?);
        }
        out.push_str("\n]\n");
        Ok(out)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn directory(&self) -> Directory {
        let mut directory = Directory::default();
        let mut listed: HashMap<String, usize> = HashMap::new();
        for colo in &self.0 {
            *listed.entry(fold(&colo.city)).or_default() += 1;
        }
        for Colo { iata, city, country } in &self.0 {
            directory.codes.insert(iata.clone());
            let city = fold(city);
            if country.is_empty() {
                // Without a country, the city alone has to tell which data center it is.
                if listed.get(&city) == Some(&1) {
                    directory.by_city.insert(city, iata.clone());
                }
            } else if let Some(code) = country_code(country) {
                directory.by_place.entry((code.to_owned(), city)).or_default().insert(iata.clone());
            } else {
                directory.unknown_countries.insert(country.clone());
            }
        }
        directory
    }
}

/// `Frankfurt, Germany - (FRA)` or, for a few territories, `Hong Kong - (HKG)`.
fn parse_name(name: &str) -> Option<Colo> {
    let (place, code) = name.trim().strip_suffix(')')?.rsplit_once(" - (")?;
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    // A country may hold " - " itself ("Congo - Kinshasa"), and a city may hold a comma.
    let (city, country) = place.rsplit_once(", ").unwrap_or((place, ""));
    let (city, country) = (tidy(city), tidy(country));
    (!city.is_empty()).then(|| Colo { iata: code.to_owned(), city, country })
}

/// Without surrounding or repeated spaces.
fn tidy(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The form names are compared in: without accents or extra spaces, in lower case. The feed and
/// the status page do not always spell a city the same way ("İstanbul", "Istanbul").
pub fn fold(text: &str) -> String {
    let decomposed = DecomposingNormalizerBorrowed::new_nfd().normalize(text);
    let letters: String = decomposed
        .chars()
        .filter(|c| !('\u{300}'..='\u{36f}').contains(c))
        .flat_map(char::to_lowercase)
        .collect();
    tidy(&letters)
}

/// What a city of the geolocation feed is on the status page.
#[derive(Debug, PartialEq, Eq)]
pub enum Found<'a> {
    One(&'a str),
    /// Several data centers share the country and the city: only an alias can tell.
    Many(Vec<&'a str>),
    None,
}

/// The data centers by place.
#[derive(Debug, Default)]
pub struct Directory {
    by_place: HashMap<(String, String), BTreeSet<String>>,
    by_city: HashMap<String, String>,
    codes: BTreeSet<String>,
    unknown_countries: BTreeSet<String>,
}

impl Directory {
    /// `country` is a two-letter code, as in the geolocation feed.
    pub fn find(&self, country: &str, city: &str) -> Found<'_> {
        let city = fold(city);
        match self.by_place.get(&(country.to_ascii_uppercase(), city.clone())) {
            Some(codes) if codes.len() == 1 => codes.first().map_or(Found::None, |code| Found::One(code)),
            Some(codes) => Found::Many(codes.iter().map(String::as_str).collect()),
            None => self.by_city.get(&city).map_or(Found::None, |code| Found::One(code)),
        }
    }

    pub fn lists(&self, code: &str) -> bool {
        self.codes.contains(code)
    }

    /// Country names of the status page that have no two-letter code here: their data centers
    /// cannot be found by place until the name is added to the table below.
    pub fn unknown_countries(&self) -> &BTreeSet<String> {
        &self.unknown_countries
    }
}

/// The two-letter code of a country as the status page names it.
pub fn country_code(name: &str) -> Option<&'static str> {
    static CODES: LazyLock<HashMap<String, &'static str>> =
        LazyLock::new(|| COUNTRIES.iter().map(|&(code, name)| (fold(name), code)).collect());
    CODES.get(&fold(name)).copied()
}

/// English country names, the short ones of the Unicode CLDR that the status page uses, and
/// then the other spellings it has been seen to use.
const COUNTRIES: &[(&str, &str)] = &[
    ("AD", "Andorra"),
    ("AE", "United Arab Emirates"),
    ("AF", "Afghanistan"),
    ("AG", "Antigua & Barbuda"),
    ("AI", "Anguilla"),
    ("AL", "Albania"),
    ("AM", "Armenia"),
    ("AO", "Angola"),
    ("AR", "Argentina"),
    ("AS", "American Samoa"),
    ("AT", "Austria"),
    ("AU", "Australia"),
    ("AW", "Aruba"),
    ("AX", "Åland Islands"),
    ("AZ", "Azerbaijan"),
    ("BA", "Bosnia & Herzegovina"),
    ("BB", "Barbados"),
    ("BD", "Bangladesh"),
    ("BE", "Belgium"),
    ("BF", "Burkina Faso"),
    ("BG", "Bulgaria"),
    ("BH", "Bahrain"),
    ("BI", "Burundi"),
    ("BJ", "Benin"),
    ("BL", "St. Barthélemy"),
    ("BM", "Bermuda"),
    ("BN", "Brunei"),
    ("BO", "Bolivia"),
    ("BQ", "Caribbean Netherlands"),
    ("BR", "Brazil"),
    ("BS", "Bahamas"),
    ("BT", "Bhutan"),
    ("BW", "Botswana"),
    ("BY", "Belarus"),
    ("BZ", "Belize"),
    ("CA", "Canada"),
    ("CD", "Congo - Kinshasa"),
    ("CF", "Central African Republic"),
    ("CG", "Congo - Brazzaville"),
    ("CH", "Switzerland"),
    ("CI", "Côte d’Ivoire"),
    ("CK", "Cook Islands"),
    ("CL", "Chile"),
    ("CM", "Cameroon"),
    ("CN", "China"),
    ("CO", "Colombia"),
    ("CR", "Costa Rica"),
    ("CU", "Cuba"),
    ("CV", "Cape Verde"),
    ("CW", "Curaçao"),
    ("CY", "Cyprus"),
    ("CZ", "Czechia"),
    ("DE", "Germany"),
    ("DJ", "Djibouti"),
    ("DK", "Denmark"),
    ("DM", "Dominica"),
    ("DO", "Dominican Republic"),
    ("DZ", "Algeria"),
    ("EC", "Ecuador"),
    ("EE", "Estonia"),
    ("EG", "Egypt"),
    ("ER", "Eritrea"),
    ("ES", "Spain"),
    ("ET", "Ethiopia"),
    ("FI", "Finland"),
    ("FJ", "Fiji"),
    ("FK", "Falkland Islands"),
    ("FM", "Micronesia"),
    ("FO", "Faroe Islands"),
    ("FR", "France"),
    ("GA", "Gabon"),
    ("GB", "United Kingdom"),
    ("GD", "Grenada"),
    ("GE", "Georgia"),
    ("GF", "French Guiana"),
    ("GG", "Guernsey"),
    ("GH", "Ghana"),
    ("GI", "Gibraltar"),
    ("GL", "Greenland"),
    ("GM", "Gambia"),
    ("GN", "Guinea"),
    ("GP", "Guadeloupe"),
    ("GQ", "Equatorial Guinea"),
    ("GR", "Greece"),
    ("GT", "Guatemala"),
    ("GU", "Guam"),
    ("GW", "Guinea-Bissau"),
    ("GY", "Guyana"),
    ("HK", "Hong Kong"),
    ("HN", "Honduras"),
    ("HR", "Croatia"),
    ("HT", "Haiti"),
    ("HU", "Hungary"),
    ("ID", "Indonesia"),
    ("IE", "Ireland"),
    ("IL", "Israel"),
    ("IM", "Isle of Man"),
    ("IN", "India"),
    ("IQ", "Iraq"),
    ("IR", "Iran"),
    ("IS", "Iceland"),
    ("IT", "Italy"),
    ("JE", "Jersey"),
    ("JM", "Jamaica"),
    ("JO", "Jordan"),
    ("JP", "Japan"),
    ("KE", "Kenya"),
    ("KG", "Kyrgyzstan"),
    ("KH", "Cambodia"),
    ("KI", "Kiribati"),
    ("KM", "Comoros"),
    ("KN", "St. Kitts & Nevis"),
    ("KP", "North Korea"),
    ("KR", "South Korea"),
    ("KW", "Kuwait"),
    ("KY", "Cayman Islands"),
    ("KZ", "Kazakhstan"),
    ("LA", "Laos"),
    ("LB", "Lebanon"),
    ("LC", "St. Lucia"),
    ("LI", "Liechtenstein"),
    ("LK", "Sri Lanka"),
    ("LR", "Liberia"),
    ("LS", "Lesotho"),
    ("LT", "Lithuania"),
    ("LU", "Luxembourg"),
    ("LV", "Latvia"),
    ("LY", "Libya"),
    ("MA", "Morocco"),
    ("MC", "Monaco"),
    ("MD", "Moldova"),
    ("ME", "Montenegro"),
    ("MF", "St. Martin"),
    ("MG", "Madagascar"),
    ("MH", "Marshall Islands"),
    ("MK", "North Macedonia"),
    ("ML", "Mali"),
    ("MM", "Myanmar (Burma)"),
    ("MN", "Mongolia"),
    ("MO", "Macao"),
    ("MP", "Northern Mariana Islands"),
    ("MQ", "Martinique"),
    ("MR", "Mauritania"),
    ("MS", "Montserrat"),
    ("MT", "Malta"),
    ("MU", "Mauritius"),
    ("MV", "Maldives"),
    ("MW", "Malawi"),
    ("MX", "Mexico"),
    ("MY", "Malaysia"),
    ("MZ", "Mozambique"),
    ("NA", "Namibia"),
    ("NC", "New Caledonia"),
    ("NE", "Niger"),
    ("NF", "Norfolk Island"),
    ("NG", "Nigeria"),
    ("NI", "Nicaragua"),
    ("NL", "Netherlands"),
    ("NO", "Norway"),
    ("NP", "Nepal"),
    ("NR", "Nauru"),
    ("NU", "Niue"),
    ("NZ", "New Zealand"),
    ("OM", "Oman"),
    ("PA", "Panama"),
    ("PE", "Peru"),
    ("PF", "French Polynesia"),
    ("PG", "Papua New Guinea"),
    ("PH", "Philippines"),
    ("PK", "Pakistan"),
    ("PL", "Poland"),
    ("PM", "St. Pierre & Miquelon"),
    ("PR", "Puerto Rico"),
    ("PS", "Palestinian Territories"),
    ("PT", "Portugal"),
    ("PW", "Palau"),
    ("PY", "Paraguay"),
    ("QA", "Qatar"),
    ("RE", "Réunion"),
    ("RO", "Romania"),
    ("RS", "Serbia"),
    ("RU", "Russia"),
    ("RW", "Rwanda"),
    ("SA", "Saudi Arabia"),
    ("SB", "Solomon Islands"),
    ("SC", "Seychelles"),
    ("SD", "Sudan"),
    ("SE", "Sweden"),
    ("SG", "Singapore"),
    ("SH", "St. Helena"),
    ("SI", "Slovenia"),
    ("SK", "Slovakia"),
    ("SL", "Sierra Leone"),
    ("SM", "San Marino"),
    ("SN", "Senegal"),
    ("SO", "Somalia"),
    ("SR", "Suriname"),
    ("SS", "South Sudan"),
    ("ST", "São Tomé & Príncipe"),
    ("SV", "El Salvador"),
    ("SX", "Sint Maarten"),
    ("SY", "Syria"),
    ("SZ", "Eswatini"),
    ("TC", "Turks & Caicos Islands"),
    ("TD", "Chad"),
    ("TG", "Togo"),
    ("TH", "Thailand"),
    ("TJ", "Tajikistan"),
    ("TL", "Timor-Leste"),
    ("TM", "Turkmenistan"),
    ("TN", "Tunisia"),
    ("TO", "Tonga"),
    ("TR", "Türkiye"),
    ("TT", "Trinidad & Tobago"),
    ("TV", "Tuvalu"),
    ("TW", "Taiwan"),
    ("TZ", "Tanzania"),
    ("UA", "Ukraine"),
    ("UG", "Uganda"),
    ("US", "United States"),
    ("UY", "Uruguay"),
    ("UZ", "Uzbekistan"),
    ("VA", "Vatican City"),
    ("VC", "St. Vincent & Grenadines"),
    ("VE", "Venezuela"),
    ("VG", "British Virgin Islands"),
    ("VI", "U.S. Virgin Islands"),
    ("VN", "Vietnam"),
    ("VU", "Vanuatu"),
    ("WF", "Wallis & Futuna"),
    ("WS", "Samoa"),
    ("YE", "Yemen"),
    ("YT", "Mayotte"),
    ("ZA", "South Africa"),
    ("ZM", "Zambia"),
    ("ZW", "Zimbabwe"),
    // Other spellings. Kosovo has no ISO code; XK is the one in common use, the feed's too.
    ("CI", "Côte d'Ivoire"),
    ("CV", "Cabo Verde"),
    ("CZ", "Czech Republic"),
    ("MK", "Macedonia"),
    ("MM", "Myanmar"),
    ("MO", "Macau"),
    ("PS", "Palestine"),
    ("TR", "Turkey"),
    ("XK", "Kosovo"),
];

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A status page with `names` among other components and enough data centers to pass for one.
    pub(crate) fn status(names: &[&str]) -> String {
        let filler = (0..MIN_LISTED_COLOS).map(|n| {
            let code: String = [n / 26, n % 26]
                .iter()
                .map(|&letter| char::from(b'A' + u8::try_from(letter % 26).unwrap()))
                .collect();
            format!("Filler {code}, Nowhere - (Q{code})")
        });
        let components: Vec<String> = ["Dashboard", "North America", "Data Loss Prevention (DLP)"]
            .into_iter()
            .chain(names.iter().copied())
            .map(str::to_owned)
            .chain(filler)
            .map(|name| serde_json::json!({ "id": "x", "name": name, "status": "operational" }).to_string())
            .collect();
        format!(r#"{{"page":{{"id":"p"}},"components":[{}]}}"#, components.join(","))
    }

    pub(crate) fn colos(names: &[&str]) -> Colos {
        Colos::from_status(&status(names)).unwrap()
    }

    #[test]
    fn names_of_the_status_page() {
        let colo = |name| parse_name(name).map(|colo| (colo.iata, colo.city, colo.country));
        let parsed = |iata: &str, city: &str, country: &str| Some((iata.into(), city.into(), country.into()));
        assert_eq!(colo("Frankfurt, Germany - (FRA)"), parsed("FRA", "Frankfurt", "Germany"));
        assert_eq!(colo("Hong Kong - (HKG)"), parsed("HKG", "Hong Kong", ""));
        assert_eq!(colo("Prishtine , Kosovo - (PRN)"), parsed("PRN", "Prishtine", "Kosovo"));
        assert_eq!(colo("Kinshasa, Congo - Kinshasa - (FIH)"), parsed("FIH", "Kinshasa", "Congo - Kinshasa"));
        assert_eq!(colo("“Jaipur”, India - (JAI) "), parsed("JAI", "“Jaipur”", "India"));
        // Products and regions are not data centers, whatever they have in brackets.
        for other in
            ["Data Loss Prevention (DLP)", "Cloud Network Interconnect (CNI)", "Europe", "API - (v4)", ""]
        {
            assert_eq!(colo(other), None, "{other}");
        }
    }

    #[test]
    fn a_short_list_is_not_a_status_page() {
        let error =
            Colos::from_status(r#"{"components":[{"name":"Frankfurt, Germany - (FRA)"}]}"#).unwrap_err();
        assert_eq!(error.to_string(), "1 data centers, fewer than the 200 a real list has");
        assert!(Colos::from_status(r#"{"error":"rate limited"}"#).is_err());
    }

    #[test]
    fn the_saved_copy_reads_back() {
        let colos = colos(&["Frankfurt, Germany - (FRA)", "Hong Kong - (HKG)", "Belém, Brazil - (BEL)"]);
        let saved = colos.render().unwrap();
        assert!(
            saved.contains("\n{\"iata\":\"BEL\",\"city\":\"Belém\",\"country\":\"Brazil\"},\n"),
            "{saved}"
        );
        assert!(saved.contains("\n{\"iata\":\"HKG\",\"city\":\"Hong Kong\",\"country\":\"\"},\n"), "{saved}");
        assert!(saved.ends_with("}\n]\n"), "{saved}");
        assert_eq!(Colos::parse(&saved).unwrap(), colos);
        assert_eq!(colos.len(), MIN_LISTED_COLOS + 3);
    }

    #[test]
    fn names_are_compared_without_accents_case_or_extra_spaces() {
        assert_eq!(fold("İstanbul"), "istanbul");
        assert_eq!(fold(" São  José dos Campos "), "sao jose dos campos");
        assert_eq!(fold("Chișinău"), "chisinau");
        assert_eq!(fold("Rio De Janeiro"), fold("Rio de Janeiro"));
        assert_ne!(fold("Frankfurt"), fold("Frankfurt-am-Main"));
    }

    #[test]
    fn cities_are_found_by_country_and_name() {
        let colos = colos(&[
            "Frankfurt, Germany - (FRA)",
            "Istanbul, Turkey - (IST)",
            "San José, Costa Rica - (SJO)",
            "San Jose, United States - (SJC)",
            "Skopje, Macedonia - (SKP)",
            "Prishtine , Kosovo - (PRN)",
            "Kinshasa, Congo - Kinshasa - (FIH)",
            "Springfield, United States - (SGF)",
            "Springfield, United States - (SPI)",
            "Atlantis, Lemuria - (ATL)",
        ]);
        let directory = colos.directory();
        assert_eq!(directory.find("DE", "Frankfurt"), Found::One("FRA"));
        assert_eq!(directory.find("de", "FRANKFURT"), Found::One("FRA"));
        assert_eq!(directory.find("TR", "İstanbul"), Found::One("IST"));
        assert_eq!(directory.find("CR", "San Jose"), Found::One("SJO"));
        assert_eq!(directory.find("US", "San José"), Found::One("SJC"));
        assert_eq!(directory.find("MK", "Skopje"), Found::One("SKP"));
        assert_eq!(directory.find("XK", "Prishtine "), Found::One("PRN"));
        assert_eq!(directory.find("CD", "Kinshasa"), Found::One("FIH"));
        // The right city in the wrong country is another city.
        assert_eq!(directory.find("AT", "Frankfurt"), Found::None);
        assert_eq!(directory.find("US", "Springfield"), Found::Many(vec!["SGF", "SPI"]));
        assert_eq!(directory.find("US", "Shelbyville"), Found::None);
        assert!(directory.lists("FRA") && !directory.lists("ZZZ"));
        // A country that the table does not know hides its data centers, and says so.
        assert_eq!(directory.find("LM", "Atlantis"), Found::None);
        assert_eq!(directory.unknown_countries().iter().collect::<Vec<_>>(), ["Lemuria", "Nowhere"]);
    }

    #[test]
    fn a_data_center_without_a_country_is_found_by_its_city_if_no_other_has_it() {
        let colos = colos(&[
            "Hong Kong - (HKG)",
            "Macau - (MFM)",
            "Georgetown - (GEO)",
            "Georgetown, Guyana - (OGL)",
            "Taipei - (TPE)",
            "Taipei, Taiwan - (TSA)",
        ]);
        let directory = colos.directory();
        assert_eq!(directory.find("HK", "Hong Kong"), Found::One("HKG"));
        assert_eq!(directory.find("MO", "Macau"), Found::One("MFM"));
        // Listed twice, the name alone does not say which one.
        assert_eq!(directory.find("MY", "Georgetown"), Found::None);
        assert_eq!(directory.find("GY", "Georgetown"), Found::One("OGL"));
        assert_eq!(directory.find("TW", "Taipei"), Found::One("TSA"));
    }

    #[test]
    fn every_country_of_the_status_page_has_a_code() {
        // The names on the page of 2026-12-09.
        let names = "Albania|Algeria|Angola|Argentina|Armenia|Australia|Austria|Azerbaijan|Bahrain|Bangladesh|\
            Barbados|Belarus|Belgium|Bhutan|Bolivia|Botswana|Brazil|Brunei|Bulgaria|Burkina Faso|Cambodia|\
            Cameroon|Canada|Chile|China|Colombia|Congo - Kinshasa|Costa Rica|Croatia|Cyprus|Czechia|\
            Côte d’Ivoire|Denmark|Djibouti|Dominican Republic|Ecuador|Egypt|Estonia|Ethiopia|Fiji|Finland|\
            France|French Polynesia|Georgia|Germany|Ghana|Greece|Grenada|Guam|Guatemala|Guyana|Honduras|\
            Hungary|Iceland|India|Indonesia|Iraq|Ireland|Israel|Italy|Jamaica|Japan|Jordan|Kazakhstan|Kenya|\
            Kosovo|Kuwait|Kyrgyzstan|Laos|Latvia|Lebanon|Lithuania|Luxembourg|Macedonia|Madagascar|Malawi|\
            Malaysia|Maldives|Malta|Mauritius|Mexico|Moldova|Mongolia|Mozambique|Namibia|Nepal|Netherlands|\
            New Caledonia|New Zealand|Nigeria|Norway|Oman|Pakistan|Panama|Paraguay|Peru|Philippines|Poland|\
            Portugal|Puerto Rico|Qatar|Romania|Russia|Rwanda|Réunion|Saudi Arabia|Senegal|Serbia|Singapore|\
            Slovakia|Slovenia|South Africa|South Korea|Spain|Sri Lanka|Suriname|Sweden|Switzerland|\
            Tajikistan|Tanzania|Thailand|Trinidad & Tobago|Tunisia|Turkey|Uganda|Ukraine|\
            United Arab Emirates|United Kingdom|United States|Vietnam|Zambia|Zimbabwe";
        let unknown: Vec<&str> =
            names.split('|').map(str::trim).filter(|name| country_code(name).is_none()).collect();
        assert_eq!(unknown, [] as [&str; 0]);
        assert_eq!(country_code("Macedonia"), Some("MK"));
        assert_eq!(country_code("north macedonia"), Some("MK"));
        assert_eq!(country_code("Kosovo"), Some("XK"));
        assert_eq!(country_code("RÉUNION"), Some("RE"));
        assert_eq!(country_code("Congo - Kinshasa"), Some("CD"));
    }

    #[test]
    fn no_country_is_named_twice_with_different_codes() {
        let mut seen: HashMap<String, &str> = HashMap::new();
        for &(code, name) in COUNTRIES {
            assert!(code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()), "{code}");
            if let Some(other) = seen.insert(fold(name), code) {
                assert_eq!(other, code, "{name}");
            }
        }
    }
}
