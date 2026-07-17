// PACE

extension ASNOID {

    static let id_pace: [UInt] = bsi_de + [0x2, 0x2, 0x4]

    static let id_pace_dh_gm: [UInt] = id_pace + [0x1]
    static let id_pace_dh_gm_3des_cbc_cbc = id_pace_dh_gm + [0x1]
    static let id_pace_dh_gm_3des_cbc_cmac_128 = id_pace_dh_gm + [0x2]
    static let id_pace_dh_gm_3des_cbc_cmac_192 = id_pace_dh_gm + [0x3]
    static let id_pace_dh_gm_3des_cbc_cmac_256 = id_pace_dh_gm + [0x4]

    static let id_pace_ecdh_gm: [UInt] = id_pace + [0x2]
    static let id_pace_ecdh_gm_3des_cbc_cbc: [UInt] = id_pace_ecdh_gm + [0x1]
    static let id_pace_ecdh_gm_aes_cbc_cmac_128 = id_pace_ecdh_gm + [0x2]
    static let id_pace_ecdh_gm_aes_cbc_cmac_192 = id_pace_ecdh_gm + [0x3]
    static let id_pace_ecdh_gm_aes_cbc_cmac_256 = id_pace_ecdh_gm + [0x4]

    static let id_pace_dh_im: [UInt] = id_pace + [0x3]
    static let id_pace_dh_im_3des_cbc_cbc: [UInt] = id_pace_dh_im + [0x1]
    static let id_pace_dh_im_aes_cbc_cmac_128: [UInt] = id_pace_dh_im + [0x2]
    static let id_pace_dh_im_aes_cbc_cmac_192: [UInt] = id_pace_dh_im + [0x3]
    static let id_pace_dh_im_aes_cbc_cmac_256: [UInt] = id_pace_dh_im + [0x4]

    static let id_pace_ecdh_im: [UInt] = id_pace + [0x4]
    static let id_pace_ecdh_im_3des_cbc_cbc: [UInt] = id_pace_ecdh_im + [0x1]
    static let id_pace_ecdh_im_aes_cbc_cmac_128: [UInt] = id_pace_ecdh_im + [0x2]
    static let id_pace_ecdh_im_aes_cbc_cmac_192: [UInt] = id_pace_ecdh_im + [0x3]
    static let id_pace_ecdh_im_aes_cbc_cmac_256: [UInt] = id_pace_ecdh_im + [0x4]

    static let validPACEProtocols: Set<[UInt]> = [
        id_pace_dh_gm_3des_cbc_cbc,
        id_pace_dh_gm_3des_cbc_cmac_128,
        id_pace_dh_gm_3des_cbc_cmac_192,
        id_pace_dh_gm_3des_cbc_cmac_256,
        id_pace_ecdh_gm_3des_cbc_cbc,
        id_pace_ecdh_gm_aes_cbc_cmac_128,
        id_pace_ecdh_gm_aes_cbc_cmac_192,
        id_pace_ecdh_gm_aes_cbc_cmac_256,
        id_pace_dh_im_3des_cbc_cbc,
        id_pace_dh_im_aes_cbc_cmac_128,
        id_pace_dh_im_aes_cbc_cmac_192,
        id_pace_dh_im_aes_cbc_cmac_256,
        id_pace_ecdh_im_3des_cbc_cbc,
        id_pace_ecdh_im_aes_cbc_cmac_128,
        id_pace_ecdh_im_aes_cbc_cmac_192,
        id_pace_ecdh_im_aes_cbc_cmac_256
    ]

}
