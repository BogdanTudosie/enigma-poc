pub struct EncryptBlobMeta {
    pub aad: AadContext,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead_algorithm: Option<AeadAlgorithm>,
}

pub type EncryptBlobMetaResponse = Envelope;