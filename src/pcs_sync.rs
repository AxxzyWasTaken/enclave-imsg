//! Direct PCS sync-key and item recovery.
//!
//! A `DirectPCSIdentityFetchResponse` does not contain plaintext private
//! keys. The TLK is self-wrapped. A candidate TLK recovered from a trusted
//! peer's TLKShare must first unwrap and reproduce itself. Only then can it
//! unwrap class C, and class C can unwrap the PCS item.
//!
//! The final `v_Data` parser is `pcs_zone::parse_pcs_private_key`, which
//! returns the P-256 public x coordinate and private scalar.

pub use crate::keychain_recovery::{
    is_pet_reauth_required, list_escrow_devices, preflight_escrow_recovery,
    recover_messages3_pcs_key, recover_messages3_pcs_key_with_pet, EscrowDeviceInfo,
    EscrowDevicePreflight, RecoveryPreflightReport, ZonePreflightStats,
};

use crate::cloudkit_proto::{
    ckcode_record_transport::Contents, CkcodeRecordTransport,
    DirectPcsIdentityFetchResponse as Response, Record,
};
use crate::error::{IMessageError, Result};
use crate::keychain::SivKey;
use crate::keychain_items::EncItem;
use base64::Engine;
use prost::Message;
use std::collections::BTreeMap;

fn shape_err(message: impl Into<String>) -> IMessageError {
    IMessageError::CloudKit(format!("PCS sync: {}", message.into()))
}

fn field<'a>(record: &'a Record, name: &str) -> Option<&'a crate::cloudkit_proto::record::Field> {
    record.record_field.iter().find(|field| {
        field.identifier.as_ref().and_then(|id| id.name.as_deref()) == Some(name)
    })
}

fn field_string(record: &Record, name: &str) -> Option<String> {
    field(record, name)?.value.as_ref()?.string_value.clone()
}

fn field_bytes(record: &Record, name: &str) -> Option<Vec<u8>> {
    field(record, name)?.value.as_ref()?.bytes_value.clone()
}

fn field_i64(record: &Record, name: &str) -> Option<i64> {
    field(record, name)?.value.as_ref()?.signed_value
}

fn record_uuid(record: &Record) -> Result<String> {
    record
        .record_identifier
        .as_ref()
        .and_then(|id| id.value.as_ref())
        .and_then(|value| value.name.clone())
        .ok_or_else(|| shape_err("record has no UUID"))
}

fn reference_uuid(record: &Record, name: &str) -> Result<String> {
    field(record, name)
        .and_then(|field| field.value.as_ref())
        .and_then(|value| value.reference_value.as_ref())
        .and_then(|reference| reference.record_identifier.as_ref())
        .and_then(|id| id.value.as_ref())
        .and_then(|value| value.name.clone())
        .ok_or_else(|| shape_err(format!("{} has no record UUID", name)))
}

fn transport_record(transport: &CkcodeRecordTransport) -> Result<Record> {
    match transport.contents.as_ref() {
        Some(Contents::WireSerialization(bytes)) => Record::decode(bytes.as_slice())
            .map_err(|error| shape_err(format!("record protobuf: {}", error))),
        Some(Contents::LocalSerialization(_)) => {
            Err(shape_err("localSerialization is not supported"))
        }
        None => Err(shape_err("empty record transport")),
    }
}

fn wrapped_key(record: &Record) -> Result<Vec<u8>> {
    let encoded = field_string(record, "wrappedkey")
        .ok_or_else(|| shape_err("sync key has no wrappedkey"))?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| shape_err(format!("wrappedkey base64: {}", error)))
}

/// Verify a candidate TLK against the self-wrapped TLK record.
///
/// This is the Rust equivalent of CKKS `trySelfWrappedKeyCandidate`. The
/// candidate must decrypt the record to exactly the same 64-byte key.
pub fn unwrap_tlk_candidate(wrapped_tlk: &[u8], candidate: &[u8]) -> Result<()> {
    let unwrapped = SivKey(candidate.to_vec()).decrypt(wrapped_tlk)?;
    if unwrapped != candidate {
        return Err(IMessageError::Crypto(
            "TLK candidate does not reproduce itself".into(),
        ));
    }
    Ok(())
}

/// Recover a PCS private key from a genuine direct response and a candidate
/// TLK obtained from a trusted peer's TLKShare.
pub fn recover_pcs_private_key(
    response: &Response,
    candidate_tlk: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let keys = recover_all_pcs_private_keys(response, candidate_tlk)?;
    keys.into_iter()
        .next()
        .ok_or_else(|| shape_err("no PCS private key material found in direct response"))
}

/// Recover ALL PCS P-256 `(public_x, private_scalar)` keypairs from a direct
/// response across rotated TLKs, multiple class keys, and multiple PCS identity
/// items.
pub fn recover_all_pcs_private_keys(
    response: &Response,
    candidate_tlk: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut tlk_records = Vec::new();
    let mut class_records = Vec::new();
    for transport in &response.synckeys {
        let record = transport_record(transport)?;
        match field_string(&record, "class").as_deref() {
            Some("tlk") => tlk_records.push(record),
            Some("classC") | Some("classA") => class_records.push(record),
            _ => {}
        }
    }
    if tlk_records.is_empty() {
        return Err(shape_err("missing TLK synckey"));
    }
    if class_records.is_empty() {
        return Err(shape_err("missing classC synckey"));
    }

    let mut verified_tlk_uuids: Vec<String> = Vec::new();
    let mut last_tlk_err: Option<IMessageError> = None;
    for tlk_record in &tlk_records {
        match unwrap_tlk_candidate(&wrapped_key(tlk_record)?, candidate_tlk) {
            Ok(()) => verified_tlk_uuids.push(record_uuid(tlk_record)?),
            Err(e) => last_tlk_err = Some(e),
        }
    }
    if verified_tlk_uuids.is_empty() {
        return Err(last_tlk_err.unwrap_or_else(|| {
            IMessageError::Crypto("TLK candidate does not reproduce itself".into())
        }));
    }

    let tlk_siv = SivKey(candidate_tlk.to_vec());
    let mut class_keys: BTreeMap<String, SivKey> = BTreeMap::new();
    for class_rec in &class_records {
        let Ok(parent_uuid) = reference_uuid(class_rec, "parentkeyref") else {
            continue;
        };
        if !verified_tlk_uuids.iter().any(|u| u == &parent_uuid) {
            continue;
        }
        let unwrapped = tlk_siv.decrypt(&wrapped_key(class_rec)?)?;
        if unwrapped.len() != 64 {
            return Err(IMessageError::Crypto("class key is not 64 bytes".into()));
        }
        class_keys.insert(record_uuid(class_rec)?, SivKey(unwrapped));
    }
    if class_keys.is_empty() {
        return Err(shape_err("classC does not wrap to the recovered TLK"));
    }

    if response.items.is_empty() {
        return Err(shape_err("response has no PCS identity"));
    }

    const SKIP: &[&str] = &[
        "gen",
        "pcspublickey",
        "UUID",
        "data",
        "pcsservice",
        "pcspublicidentity",
        "parentkeyref",
        "uploadver",
        "wrappedkey",
        "encver",
    ];

    let mut recovered: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut last_item_err: Option<IMessageError> = None;

    for identity in &response.items {
        let Some(item_transport) = identity.item.as_ref() else {
            last_item_err = Some(shape_err("PCS identity has no item"));
            continue;
        };
        let item = match transport_record(item_transport) {
            Ok(rec) => rec,
            Err(e) => {
                last_item_err = Some(e);
                continue;
            }
        };
        let parent_uuid = match reference_uuid(&item, "parentkeyref") {
            Ok(u) => u,
            Err(e) => {
                last_item_err = Some(e);
                continue;
            }
        };
        let Some(class_key) = class_keys.get(&parent_uuid) else {
            last_item_err = Some(shape_err("item does not wrap to classC"));
            continue;
        };

        let mut aad_fields = BTreeMap::new();
        for record_field in &item.record_field {
            let Some(name) = record_field.identifier.as_ref().and_then(|id| id.name.as_deref())
            else {
                continue;
            };
            if SKIP.contains(&name) || name.starts_with("server_") {
                continue;
            }
            let Some(value) = &record_field.value else { continue };
            if let Some(string) = &value.string_value {
                aad_fields.insert(name.to_string(), string.as_bytes().to_vec());
            } else if let Some(bytes) = &value.bytes_value {
                aad_fields.insert(name.to_string(), bytes.clone());
            } else if let Some(integer) = value.signed_value {
                aad_fields.insert(name.to_string(), integer.to_le_bytes().to_vec());
            } else if let Some(double) = value.double_value {
                aad_fields.insert(name.to_string(), (double as u64).to_le_bytes().to_vec());
            } else if let Some(date) = &value.date_value {
                if let Some(t) = date.time {
                    let rfc3339 = crate::ckks::format_unix_rfc3339_secs(t.trunc() as i64);
                    aad_fields.insert(name.to_string(), rfc3339.into_bytes());
                }
            }
        }

        let encrypted = EncItem {
            uuid: record_uuid(&item)?,
            gen: field_i64(&item, "gen").unwrap_or(0),
            pcspublickey: field_bytes(&item, "pcspublickey"),
            data: match field_bytes(&item, "data") {
                Some(d) => d,
                None => {
                    last_item_err = Some(shape_err("item has no data"));
                    continue;
                }
            },
            pcsservice: field_i64(&item, "pcsservice"),
            pcspublicidentity: field_bytes(&item, "pcspublicidentity"),
            parent_key_id: parent_uuid,
            wrappedkey: match field_string(&item, "wrappedkey") {
                Some(w) => w,
                None => {
                    last_item_err = Some(shape_err("item has no wrappedkey"));
                    continue;
                }
            },
            encver: field_i64(&item, "encver").unwrap_or(1),
            aad_fields,
        };
        let plaintext = match encrypted.decrypt(class_key) {
            Ok(pt) => pt,
            Err(e) => {
                last_item_err = Some(e);
                continue;
            }
        };
        let plist = match plist::from_bytes::<plist::Value>(&plaintext) {
            Ok(p) => p,
            Err(error) => {
                last_item_err = Some(shape_err(format!("item plist: {}", error)));
                continue;
            }
        };
        let Some(dictionary) = plist.into_dictionary() else {
            last_item_err = Some(shape_err("item plist is not a dictionary"));
            continue;
        };
        let dictionary = match crate::keychain_items::decrypt_entry(&dictionary, class_key) {
            Ok(d) => d,
            Err(e) => {
                last_item_err = Some(e);
                continue;
            }
        };
        let Some(key_der) = dictionary.get("v_Data").and_then(|value| value.as_data()) else {
            last_item_err = Some(shape_err("item has no v_Data"));
            continue;
        };
        let verified = crate::pcs_zone::parse_verified_ec_private_keys(key_der);
        let parsed = if !verified.is_empty() {
            verified
        } else {
            crate::pcs_zone::parse_all_pcs_private_keys(key_der)
        };
        if parsed.is_empty() {
            match crate::pcs_zone::parse_pcs_private_key(key_der) {
                Ok(pair) => {
                    if !recovered.iter().any(|(_, d)| d == &pair.1) {
                        recovered.push(pair);
                    }
                }
                Err(e) => last_item_err = Some(e),
            }
        } else {
            for pair in parsed {
                if !recovered.iter().any(|(_, d)| d == &pair.1) {
                    recovered.push(pair);
                }
            }
        }
    }

    if recovered.is_empty() {
        return Err(last_item_err
            .unwrap_or_else(|| shape_err("no PCS private key material found in direct response")));
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudkit_proto::{
        record::field::{Identifier as FieldIdentifier, Value as FieldValue},
        Reference, DirectPcsIdentity, Identifier, PcsService, RecordIdentifier,
        RecordZoneIdentifier,
    };
    use aes9::Aes256;
    use aes_siv::siv::CmacSiv;
    use aes_siv::KeyInit;

    const TLK: [u8; 64] = [0x11; 64];
    const CLASS_C: [u8; 64] = [0x22; 64];
    const RECORD_KEY: [u8; 64] = [0x33; 64];
    const CLASS_C_UUID: &str = "class-c-uuid";
    const TLK_UUID: &str = "tlk-uuid";

    fn identifier(name: &str) -> FieldIdentifier {
        FieldIdentifier { name: Some(name.to_string()) }
    }

    fn string_field(name: &str, value: &str) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(identifier(name)),
            value: Some(FieldValue {
                string_value: Some(value.to_string()),
                ..Default::default()
            }),
        }
    }

    fn bytes_field(name: &str, value: &[u8]) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(identifier(name)),
            value: Some(FieldValue {
                bytes_value: Some(value.to_vec()),
                ..Default::default()
            }),
        }
    }

    fn int_field(name: &str, value: i64) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(identifier(name)),
            value: Some(FieldValue {
                signed_value: Some(value),
                ..Default::default()
            }),
        }
    }

    fn record_id(uuid: &str) -> RecordIdentifier {
        RecordIdentifier {
            value: Some(Identifier {
                name: Some(uuid.to_string()),
                r#type: Some(crate::cloudkit_proto::identifier::Type::Record as i32),
            }),
            zone_identifier: Some(RecordZoneIdentifier {
                value: Some(Identifier {
                    name: Some("ProtectedCloudStorage".into()),
                    r#type: Some(crate::cloudkit_proto::identifier::Type::RecordZone as i32),
                }),
                owner_identifier: None,
                environment: None,
            }),
        }
    }

    fn reference_field(name: &str, uuid: &str) -> crate::cloudkit_proto::record::Field {
        crate::cloudkit_proto::record::Field {
            identifier: Some(identifier(name)),
            value: Some(FieldValue {
                reference_value: Some(Reference {
                    r#type: None,
                    record_identifier: Some(record_id(uuid)),
                }),
                ..Default::default()
            }),
        }
    }

    fn base_record(uuid: &str, record_type: &str) -> Record {
        Record {
            record_identifier: Some(record_id(uuid)),
            r#type: Some(crate::cloudkit_proto::record::Type {
                name: Some(record_type.to_string()),
            }),
            ..Default::default()
        }
    }

    fn sync_record(uuid: &str, class: &str, wrapped: &[u8], parent: Option<&str>) -> Record {
        let mut record = base_record(uuid, "synckey");
        record.record_field = vec![
            string_field("class", class),
            string_field(
                "wrappedkey",
                &base64::engine::general_purpose::STANDARD.encode(wrapped),
            ),
        ];
        if let Some(parent) = parent {
            record.record_field.push(reference_field("parentkeyref", parent));
        }
        record
    }

    fn item_record(public_key: &[u8], private_key: &[u8]) -> Record {
        let uuid = "item-uuid";
        let public_identity = [0x42u8; 149];
        let mut der = vec![0x30, 0x42, 0x04, 0x40];
        der.extend_from_slice(public_key);
        der.extend_from_slice(private_key);
        let item = plist::Value::Dictionary(plist::Dictionary::from_iter([(
            "v_Data",
            plist::Value::Data(der),
        )]));
        let mut plaintext = Vec::new();
        plist::to_writer_binary(&mut plaintext, &item).unwrap();
        plaintext.push(0x80);
        let mut blocks = plaintext.len().div_ceil(20);
        if blocks == 1 {
            blocks += 1;
        }
        plaintext.resize(blocks * 20, 0);

        let iv = [0x07u8; 16];
        let aad = BTreeMap::from_iter([
            ("UUID".to_string(), uuid.as_bytes().to_vec()),
            ("encver".to_string(), 2i64.to_le_bytes().to_vec()),
            ("gen".to_string(), 0i64.to_le_bytes().to_vec()),
            ("pcspublicidentity".to_string(), public_identity.to_vec()),
            ("pcspublickey".to_string(), public_key.to_vec()),
            ("pcsservice".to_string(), 10i64.to_le_bytes().to_vec()),
            ("wrappedkey".to_string(), CLASS_C_UUID.as_bytes().to_vec()),
        ]);
        let mut headers = vec![iv.to_vec()];
        headers.extend(aad.into_values());
        let header_refs: Vec<&[u8]> = headers.iter().map(|header| &header[..]).collect();
        let mut cipher = CmacSiv::<Aes256>::new_from_slice(&RECORD_KEY).unwrap();
        let ciphertext = cipher.encrypt(&header_refs[..], &plaintext).unwrap();

        let mut record = base_record(uuid, "item");
        record.record_field = vec![
            bytes_field("data", &[&iv[..], &ciphertext[..]].concat().as_slice()),
            int_field("encver", 2),
            int_field("gen", 0),
            reference_field("parentkeyref", CLASS_C_UUID),
            bytes_field("pcspublicidentity", &public_identity),
            bytes_field("pcspublickey", public_key),
            int_field("pcsservice", 10),
            string_field(
                "wrappedkey",
                &base64::engine::general_purpose::STANDARD.encode(
                    SivKey(CLASS_C.to_vec()).encrypt(&RECORD_KEY).unwrap(),
                ),
            ),
        ];
        record
    }

    fn transport(record: &Record) -> CkcodeRecordTransport {
        CkcodeRecordTransport {
            contents: Some(Contents::WireSerialization(record.encode_to_vec())),
            encrypted_master_key: None,
        }
    }

    fn fixture() -> (Response, Vec<u8>, Vec<u8>) {
        let private_key: Vec<u8> = (32u8..64).collect();
        let public_key: Vec<u8> = crate::p256::public_x_from_scalar(&private_key);
        let response = Response {
            items: vec![DirectPcsIdentity {
                item: Some(transport(&item_record(&public_key, &private_key))),
                pcs_service: Some(PcsService {
                    service_identifier: Some(10),
                    public_key: Some(public_key.clone()),
                    zone: Some("ProtectedCloudStorage".into()),
                }),
            }],
            synckeys: vec![
                transport(&sync_record(
                    TLK_UUID,
                    "tlk",
                    &SivKey(TLK.to_vec()).encrypt(&TLK).unwrap(),
                    None,
                )),
                transport(&sync_record(
                    CLASS_C_UUID,
                    "classC",
                    &SivKey(TLK.to_vec()).encrypt(&CLASS_C).unwrap(),
                    Some(TLK_UUID),
                )),
            ],
        };
        (response, public_key, private_key)
    }

    #[test]
    fn recovers_private_key_through_tlk_and_class_c() {
        let (response, public_key, private_key) = fixture();
        let recovered = recover_pcs_private_key(&response, &TLK).unwrap();
        assert_eq!(recovered, (public_key, private_key));
    }

    #[test]
    fn wrong_tlk_candidate_fails_closed() {
        let (response, _, _) = fixture();
        let error = recover_pcs_private_key(&response, &[0x44; 64]);
        assert!(error.is_err());
    }

    #[test]
    fn recovers_multiple_identities_across_rotated_synckeys() {
        let (mut response, pub1, priv1) = fixture();
        let other_tlk = [0x99u8; 64];
        let other_class_c = [0x88u8; 64];
        // Prepend/append unrelated rotated TLK and classC synckeys that should not break recovery.
        response.synckeys.push(transport(&sync_record(
            "old-tlk-uuid",
            "tlk",
            &SivKey(other_tlk.to_vec()).encrypt(&other_tlk).unwrap(),
            None,
        )));
        response.synckeys.push(transport(&sync_record(
            "old-class-c-uuid",
            "classC",
            &SivKey(other_tlk.to_vec()).encrypt(&other_class_c).unwrap(),
            Some("old-tlk-uuid"),
        )));

        // Add a second PCS identity item under the active classC key.
        let priv2: Vec<u8> = (64u8..96).collect();
        let pub2 = crate::p256::public_x_from_scalar(&priv2);
        response.items.push(DirectPcsIdentity {
            item: Some(transport(&item_record(&pub2, &priv2))),
            pcs_service: Some(PcsService {
                service_identifier: Some(10),
                public_key: Some(pub2.clone()),
                zone: Some("ProtectedCloudStorage".into()),
            }),
        });

        let all = recover_all_pcs_private_keys(&response, &TLK).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], (pub1, priv1));
        assert_eq!(all[1], (pub2, priv2));
    }
}
