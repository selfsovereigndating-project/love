//! Each leaf's credential names a device in its owner's KEL (LP-52 §2).

use crate::common::{NET, Person, kels, key, record, signed, signer};
use love_chat::{
    device::{self, CredentialError, Member},
    provider::MlsSigner,
};
use love_identity::inception;
use love_proto::{cose, schema::Bytes};
use openmls::prelude::{BasicCredential, Credential, CredentialType};

// spec: LP-52-R6
// spec: LP-52-R7
#[test]
fn a_device_of_the_kel_is_accepted() {
    let mut alice = Person::new(1);
    let phone = alice.delegate(11);
    let known = kels(&[&alice]);
    for device in [&alice.key, &phone] {
        let mls = MlsSigner::generate().unwrap();
        let credential = device::credential(device, &alice.aid, &NET, &mls).unwrap();
        assert_eq!(credential.signature_key.as_slice(), mls.public_key());
        let member = device::verify(&credential.credential, &mls.public_key(), &NET, &known);
        assert_eq!(
            member,
            Ok(Member {
                aid: alice.aid,
                device: inception::key_digest(&key(device)),
            })
        );
    }
}

/// The ML-DSA half of a composite key made from a seed is the ML-DSA key
/// made from the same seed: a careless client could reuse it.
// spec: LP-52-R4
#[test]
fn the_mls_key_is_never_half_of_the_device_key() {
    let alice = Person::new(1);
    let shared = MlsSigner::from_seed(&[1; 32]);
    let half = alice.key.public_key().as_bytes()[..shared.public_key().len()].to_vec();
    assert_eq!(shared.public_key(), half);
    let made = device::credential(&alice.key, &alice.aid, &NET, &shared);
    assert_eq!(made.err(), Some(CredentialError::SharedKey));

    let credential = signed(&record(&alice, &alice.key, &half), &alice.key);
    let checked = device::verify(&credential, &half, &NET, &kels(&[&alice]));
    assert_eq!(checked, Err(CredentialError::SharedKey));
}

// spec: LP-52-R6
// spec: LP-52-R7
#[test]
fn credentials_that_break_the_rules_are_refused() {
    let mut alice = Person::new(1);
    let phone = alice.delegate(11);
    let stranger = signer(12);
    let mls = MlsSigner::generate().unwrap().public_key();
    let known = kels(&[&alice]);
    let check = |credential: &Credential| device::verify(credential, &mls, &NET, &known).err();
    let good = record(&alice, &alice.key, &mls);
    assert_eq!(check(&signed(&good, &alice.key)), None);

    let mut other_net = good.clone();
    other_net.hdr.net = [6; 32];
    let mut expiring = good.clone();
    expiring.hdr.exp = Some(1);
    let mut other_key = good.clone();
    other_key.mls = Bytes(vec![1; 3]);
    let mut unknown = good.clone();
    unknown.aid = [9; 32];
    let cases = [
        (
            signed(&other_net, &alice.key),
            CredentialError::WrongNetwork,
        ),
        (signed(&expiring, &alice.key), CredentialError::WrongNetwork),
        (signed(&other_key, &alice.key), CredentialError::WrongKey),
        (signed(&unknown, &alice.key), CredentialError::UnknownMember),
        (
            signed(&record(&alice, &stranger, &mls), &stranger),
            CredentialError::UnknownDevice,
        ),
        // Names the identity's key, signed by the phone.
        (signed(&good, &phone), CredentialError::BadSignature),
        (
            Credential::new(CredentialType::X509, vec![0]),
            CredentialError::Malformed,
        ),
        (
            BasicCredential::new(b"alice".to_vec()).into(),
            CredentialError::Malformed,
        ),
        (
            BasicCredential::new(cose::sign(&alice.key, &NET, &good.hdr).unwrap()).into(),
            CredentialError::Malformed,
        ),
    ];
    for (credential, error) in cases {
        assert_eq!(check(&credential), Some(error), "{error}");
    }
}

// spec: LP-52-R7
#[test]
fn revoked_devices_and_deleted_identities_are_refused() {
    let mut alice = Person::new(1);
    let phone = alice.delegate(11);
    let mls = MlsSigner::generate().unwrap();
    let on_phone = device::credential(&phone, &alice.aid, &NET, &mls).unwrap();
    let on_key = device::credential(&alice.key, &alice.aid, &NET, &mls).unwrap();
    let check = |c: &openmls::prelude::CredentialWithKey, alice: &Person| {
        device::verify(&c.credential, &mls.public_key(), &NET, &kels(&[alice])).err()
    };
    assert_eq!(check(&on_phone, &alice), None);
    alice.revoke(&phone);
    assert_eq!(
        check(&on_phone, &alice),
        Some(CredentialError::UnknownDevice)
    );
    assert_eq!(check(&on_key, &alice), None);
    alice.delete();
    assert_eq!(check(&on_key, &alice), Some(CredentialError::Deleted));
}

#[test]
fn error_codes_differ() {
    let all = [
        CredentialError::Malformed,
        CredentialError::WrongNetwork,
        CredentialError::WrongKey,
        CredentialError::UnknownMember,
        CredentialError::Deleted,
        CredentialError::UnknownDevice,
        CredentialError::BadSignature,
        CredentialError::SharedKey,
    ];
    let mut codes: Vec<_> = all.iter().map(ToString::to_string).collect();
    assert_eq!(codes[0], all[0].code());
    codes.sort();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
}
