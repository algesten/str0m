//! Conversions from the dimpl DTLS engine's values, for providers built on dimpl.

use super::dtls::{DtlsImplError, DtlsOutput, KeyingMaterial, ProtocolVersion, SrtpProfile};

impl From<dimpl::Error> for DtlsImplError {
    fn from(error: dimpl::Error) -> Self {
        match error {
            dimpl::Error::ConnectionClosed => Self::ConnectionClosed,
            other => Self::Other(Box::new(other)),
        }
    }
}

impl From<dimpl::ProtocolVersion> for ProtocolVersion {
    fn from(value: dimpl::ProtocolVersion) -> Self {
        Self::from_u16(value.as_u16())
    }
}

impl TryFrom<dimpl::SrtpProfile> for SrtpProfile {
    type Error = DtlsImplError;

    fn try_from(profile: dimpl::SrtpProfile) -> Result<Self, Self::Error> {
        match profile {
            dimpl::SrtpProfile::AES128_CM_SHA1_80 => Ok(Self::AES128_CM_SHA1_80),
            dimpl::SrtpProfile::AEAD_AES_128_GCM => Ok(Self::AEAD_AES_128_GCM),
            dimpl::SrtpProfile::AEAD_AES_256_GCM => Ok(Self::AEAD_AES_256_GCM),
            _ => Err(DtlsImplError::UnsupportedSrtpProfile),
        }
    }
}

impl<'a> TryFrom<dimpl::Output<'a>> for DtlsOutput<'a> {
    type Error = DtlsImplError;

    fn try_from(output: dimpl::Output<'a>) -> Result<Self, Self::Error> {
        Ok(match output {
            dimpl::Output::Packet(v) => Self::Packet(v),
            dimpl::Output::BufferTooSmall { needed } => Self::BufferTooSmall { needed },
            dimpl::Output::Timeout(t) => Self::Timeout(t),
            dimpl::Output::Connected => Self::Connected,
            dimpl::Output::PeerCert(v) => Self::PeerCert(v),
            dimpl::Output::KeyingMaterial(material, profile) => {
                let profile = profile.try_into()?;
                Self::KeyingMaterial(KeyingMaterial::new(&material), profile)
            }
            dimpl::Output::ApplicationData(v) => Self::ApplicationData(v),
            dimpl::Output::CloseNotify => Self::CloseNotify,
            _ => return Err(DtlsImplError::UnsupportedProviderOutput),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::time::Instant;

    use super::*;

    #[test]
    fn outputs_keep_their_payload() {
        let bytes = [1, 2, 3];
        let now = Instant::now();

        let output = DtlsOutput::try_from(dimpl::Output::Packet(&bytes)).unwrap();
        assert!(matches!(output, DtlsOutput::Packet(v) if std::ptr::eq(v, &bytes[..])));

        let output = DtlsOutput::try_from(dimpl::Output::PeerCert(&bytes)).unwrap();
        assert!(matches!(output, DtlsOutput::PeerCert(v) if std::ptr::eq(v, &bytes[..])));

        let output = DtlsOutput::try_from(dimpl::Output::ApplicationData(&bytes)).unwrap();
        assert!(matches!(output, DtlsOutput::ApplicationData(v) if std::ptr::eq(v, &bytes[..])));

        let output = DtlsOutput::try_from(dimpl::Output::BufferTooSmall { needed: 4096 }).unwrap();
        assert!(matches!(
            output,
            DtlsOutput::BufferTooSmall { needed: 4096 }
        ));

        let output = DtlsOutput::try_from(dimpl::Output::Timeout(now)).unwrap();
        assert!(matches!(output, DtlsOutput::Timeout(t) if t == now));

        let output = DtlsOutput::try_from(dimpl::Output::Connected).unwrap();
        assert!(matches!(output, DtlsOutput::Connected));

        let output = DtlsOutput::try_from(dimpl::Output::CloseNotify).unwrap();
        assert!(matches!(output, DtlsOutput::CloseNotify));
    }

    #[test]
    fn keying_material_keeps_its_bytes_and_profile() {
        let profiles = [
            (
                dimpl::SrtpProfile::AEAD_AES_256_GCM,
                SrtpProfile::AEAD_AES_256_GCM,
            ),
            (
                dimpl::SrtpProfile::AEAD_AES_128_GCM,
                SrtpProfile::AEAD_AES_128_GCM,
            ),
            (
                dimpl::SrtpProfile::AES128_CM_SHA1_80,
                SrtpProfile::AES128_CM_SHA1_80,
            ),
        ];
        for (profile, expected) in profiles {
            let bytes = vec![9; expected.keying_material_len()];
            let material = dimpl::KeyingMaterial::new(&bytes);
            let output = dimpl::Output::KeyingMaterial(material, profile);
            let DtlsOutput::KeyingMaterial(material, selected) =
                DtlsOutput::try_from(output).unwrap()
            else {
                panic!("not keying material");
            };
            assert_eq!(&*material, &bytes[..]);
            assert_eq!(selected, expected);
        }
    }

    #[test]
    fn errors_keep_their_source() {
        let error = DtlsImplError::from(dimpl::Error::ConnectionClosed);
        assert!(matches!(error, DtlsImplError::ConnectionClosed));

        let original = dimpl::Error::ReceiveQueueFull;
        let error = DtlsImplError::from(original.clone());
        let source = error.source().unwrap().downcast_ref::<dimpl::Error>();
        assert_eq!(source, Some(&original));
    }

    #[test]
    fn protocol_version_keeps_its_wire_value() {
        for version in [
            dimpl::ProtocolVersion::DTLS1_0,
            dimpl::ProtocolVersion::DTLS1_2,
            dimpl::ProtocolVersion::DTLS1_3,
            dimpl::ProtocolVersion::from_u16(0x1234),
        ] {
            assert_eq!(ProtocolVersion::from(version).as_u16(), version.as_u16());
        }
    }
}
