use core_crypto::cpace_oquake::{
    CPACEOQUAKE_P384_MSG1_LEN, CPACEOQUAKE_P384_MSG2_PREFIX, CpaceOquakeAnswer, CpaceOquakeOffer,
    cpace_oquake_answer, cpace_oquake_confirm, cpace_oquake_offer, cpace_oquake_seal,
};
use core_crypto::oquake::{DST_CPACEOQUAKE_P384_1024, OQUAKE_INIT_LEN, OQUAKE_RESP_LEN};
use core_crypto::pq_mlkem1024::OsEntropy;
use core_crypto::{PinCode, SessionKey, compute_slot_id, open_pake_payload, seal_pake_payload};
use core_net::chunk::{
    CHUNK_FRAME_TYPE, CHUNK_HEADER_BYTES, COOKIE_LEN, Chunk, MAX_CHUNK_PAYLOAD, MAX_DATAGRAM_BYTES,
    PacedQueue, Reassembler, Route, SLOWEST_LINK_BPS, retry_after, split_message,
};
use core_net::cookie::{
    AddressGate, COOKIE_CHALLENGE_TYPE, COOKIE_FRAME_LEN, COOKIE_REQUEST_TYPE, CookieFrame,
    CookieJar, GateDecision,
};
use core_net::hushv3::{
    HUSH_FRAME_COMMIT, HUSH_FRAME_HEADER_BYTES, HUSH_FRAME_KEY_PACKAGE, HUSH_FRAME_PAKE_ANSWER,
    HUSH_FRAME_PAKE_OFFER, HUSH_FRAME_PAKE_SEAL, HUSH_FRAME_WELCOME,
};
use core_net::{CONTROL_MAGIC, ControlSignal, NetProfile, NetworkImpairment, PROTOCOL_VERSION};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const STEP: Duration = Duration::from_millis(10);
const RETRY_BASE: Duration = Duration::from_millis(1500);
const JOINER_STARTS: Duration = Duration::from_secs(4);
const GIVE_UP: Duration = Duration::from_secs(90);
const SEEDS: u64 = 12;
const HOST_ID: u16 = 1;
const JOINER_ID: u16 = 2;
const ATTACKER_ID: u16 = 0x0bad;
const ROOM_ID: u32 = 0x5eed_0001;
const KIND_REGISTER: u8 = 1;
const REGISTER_LEN: usize = 20;
const PAKE_INIT_PAYLOAD_LEN: usize = CPACEOQUAKE_P384_MSG1_LEN;
const PAKE_RESP_PAYLOAD_LEN: usize = CPACEOQUAKE_P384_MSG2_PREFIX + OQUAKE_INIT_LEN;
const PAKE_FIN_PAYLOAD_LEN: usize = OQUAKE_RESP_LEN;
const PAKE_INIT_FRAME_LEN: usize = HUSH_FRAME_HEADER_BYTES + PAKE_INIT_PAYLOAD_LEN;
const PAKE_RESP_FRAME_LEN: usize = HUSH_FRAME_HEADER_BYTES + PAKE_RESP_PAYLOAD_LEN;
const PAKE_FIN_FRAME_LEN: usize = HUSH_FRAME_HEADER_BYTES + PAKE_FIN_PAYLOAD_LEN;
const MLS_KEY_PACKAGE_LEN: usize = 3687;
const MLS_COMMIT_LEN: usize = 3960;
const MLS_WELCOME_LEN: usize = 5952;
const PAKE_SEAL_LEN: usize = 16;
const KEY_PACKAGE_FRAME_LEN: usize = HUSH_FRAME_HEADER_BYTES + MLS_KEY_PACKAGE_LEN + PAKE_SEAL_LEN;
const COMMIT_FRAME_LEN: usize = HUSH_FRAME_HEADER_BYTES + MLS_COMMIT_LEN;
const WELCOME_FRAME_LEN: usize = HUSH_FRAME_HEADER_BYTES + MLS_WELCOME_LEN + PAKE_SEAL_LEN;
const GROUP_REQUEST_LEN: usize = PAKE_FIN_FRAME_LEN + KEY_PACKAGE_FRAME_LEN;
const GROUP_REPLY_LEN: usize = COMMIT_FRAME_LEN + WELCOME_FRAME_LEN;
const PROFILES: [NetProfile; 4] = [
    NetProfile::Gprs2G,
    NetProfile::Edge275G,
    NetProfile::Weak3G,
    NetProfile::Strong3G,
];

const MLS_KEY_PACKAGE_HEX: &str = concat!(
    "0001000500010014468131576c5c0c3656ca5bb3c09a2d5154ffa77cf1d22bf53403fa7086068b43cbea5f7ac1a1531aa6a16818f557c888221d169636100a5e13b9c5daf3479cd70986363183558926",
    "4b443ed917f8e97a48e52ac0cb8599311771a53625459fcf76a65fe21198c3b69f9123628753ff4a83072b5485e367136778da027cc7eaaf4782b2d9479b1eb79954186bc14cb667290b4918ad170921",
    "20dc50fc7043e4b77f35f13d2265caaf2bc380e1105f17b09710c5756522906b09dc613c72e60f2ea89cab930b82948349cc8023fc2fc97485634249d896024bda6e77c0753bec56bdb11aac5592fc19",
    "bbc31471e808276811946f7c01d162209afc961b06be5fb5752f8b4a01a28b05e135083061855c8c40a8077bfc3767496c54c14ad224bb88fb2771e414edb47acb8545b1e19e53290bcad86de19aa58d",
    "12a760a7c163968de83716db5a4fefd90f04552e0947c736f4a71b4192b4cb389f3c3a96c2639b459b20c61a8804ba450323572cb186ea105f59b3dc0cb1633b20a40c067e8cc5f9d83a9c6632f10663",
    "457425847461ed7aa83b00a71bb7a67210054ae1a79d44324d182dd8fa8234f6363e6caec1a7503da95e27d5c872ac0c715bc511d19f1cfb8ad8229541ac29946587c7802e0a60b5bf025811a2455d65",
    "343a5b00e700bad89bba30c5691f737a5f498b339c9f83b139e66c16c4c46a7d140ea6c35bd9880a6859770dfca2bcbc0124b63feef70b8f5b77e056b8f4d11e2a967be1a04d369064dbb87e6b087fff",
    "f70ef2a706a586c92c622ca2b08609643a7a32a35a3c516ce66f0fb39edeba7c553564c78a3d851028c12178f3179898c41cbd6878dfa8a9214b7da6e79507b3742da757c9cbab67c063320977c984bc",
    "0505b4cc547a98550d2d65532b56197d972707b79f857bce3391a9bc03963c023997d8300bf682262a6bfeb6278e1aaa7c036c1a8697b46061d83b7ba0e8ce450c038caba55caa4b737204c9b2a666bc",
    "7bdd2b31da940646e73c2c679e14da9842ea766914868a63431bd2bc5fc4a134234c53494871951125c3adb7c542f9923f133907579bcc3c684db5b56873b88f82e79f0de1170c66806f8755a8d2ca1c",
    "0c5209b42d3f554e91d6b295ebaba5623ca8e697f2410436d8a6ae785add776712370909e7af608724ae415261d33f68f06e112376630b8cef1485d07ab6a1b3b292538089164871db611cf26cfd117a",
    "fe1991020c0aa63abe26e5637fb36de193bd1a8505ffc5b64597bfe7a12574e533a6f89799c10963485ea6964cc5419e1508390d9bbb70a1a66881839e7106eaeaa96ca10d039701cc4c234dd98d9556",
    "aa543730db7674f14c4f8092111a478427907b6e648f92b068995850f4b04c822602bf962a44d6462a34075371b0ce92074e4568802954c30c6ac564a462592f25434cb47c288b31427ba86e91b4c9c3",
    "5cb98771c96b73c0f7c2097db4bfbc721f254a98d56758b9e11908756a4fd86d67a5b806b55aeee385eed926ec21485eb6b7c298c4befb95638b70d89ab82435cc97b9cd7afb55e35a28e507a408c166",
    "28e54990493a2fd27e0b194ffae06cdd378e8ce43fe23c3766874cc35a9260f445fdf0ad7bfcc721e2c24d091701845f21f5b934fb37fd4c736f2ca6661ba9df1ca0d2e5b3f5d76f5d83add5009fa144",
    "2b8e2b558081b70dfc8ffcfcadcadb8c16a9640c081c0b27461ac59e844206cad922e267b1a69a8556c9aa3429301fdc4d0eab74d59a62db97cb3f49cff07a2bb1283d32fc2574b09b19e0074bb679c6",
    "942fb0e4c074f78ac116664aa4cdc2cb4b2fd96e46c3aa9b507807913aa3f11a77957f37e44044ba70d58165ab397d4bbb56415badb495a675f656f57558e39aa00aca4e314cb430cb11e9dc70699cb2",
    "d5069020c320ef449125ca5e2085cd2a512fab679b092cc6f91a832fd2a6bcdc1c61e7093613046282c5de282e7f285b672766f2590026c33c1ffcb78a8b35a779a7c36bca6bc4bb3d62a3990a701c7c",
    "33c2e8966e595afda6bc85a73a2f493620c58b9ec5bbc0a626c48bc6850b5bded4aa1d7939ec653340323abfc62b03e55b06e3b68952958f699fc3ecaa713622097ca7f2dc84704b7d3e9b79dca9bd65",
    "1a193f47b94cc0c7d7bcb25c985309906f4f6227ed945acf2001f28690eecf6399b5ba434077713e9bb130b3430e9fa05554c18b9f2bcec64c3c044af30ef47fa270c9b51444658fa5bfc4cfecf03db3",
    "bb5949faf321627ba13fdb774a564ae0d5df2eec3bbd0e38cdca159296576f474697682872a13ca984312a907e95faa3a8492c29bbf0b90453d34e27f7321bdd322d288b255c7801facfec46818f7027",
    "4b41a01d910a9adc55aa6ccba298b8d7d96c746918865b4fc3c27cbbe5989e80c379ac6626d3b4677b35cd4289f74c972dc6834c00b1facb2909f94653c6be6109b74d85a7d4203af7259adbd4921406",
    "a1ddc15a71825753e43a83491a183a9841753ec02ac304c68a17292fc9d29023e115b3209621257c409bb18f17ba66e7b655b613692407ecf73ce962bf85ba63fe4501e5e92a2896558c01ce82a10c3b",
    "6bba412104ab210c902a3452c22af7a88ee3b5283bda0c5dc3ad02b0b74b45b05c362d2ce63c068515ef980f46502e673a2c2e3861c8162068e26c4eb362e0485980b32dffa758dcd4027304b1f84a76",
    "6eaca0fd279d0f413f43c7ac0a1754e615779a6395b982a27c5b8710e4ab6ccbb02f31404c267ad200570c098ca3f55883cc920220031e56c8596530b1e403075c562d3989252a4fd73c941d30bba967",
    "0a9aba02eada616faa9acc6a919d108d3954ae3e1b3dece57337bb071705357eaa39d47678fe0b5e57c30d637273723b462e43c0701a46a12624b3fb851a82b094a186d7d46c81988999e946d239b561",
    "6101305086188aca0fa3691088bd9063a091099a545371916657aab081d020000c341fbec388f1d66454056dbd98ade5fc9adc3004c4bb79f0b5bed40a66b43629d0332438663cbb6a17839c9b543438",
    "02190aea415fe22b20234b8cd851b4c864c3ed172b72f72da2a42e0f367122e6457f49ad51859dcc86a53af45c65936293ea28118254e01a07b7b3ac0c617a63c8990afbcd3d611084d70a53f51a432a",
    "0bde8b487424510a5206d665a6d9c982baa03ba330c90eb0a8b066029330a9866c43f49b65962999bb723b20f00053228cb7d5b9bcfb0762b26d0e127592326b2dfa4c0fc14c206b1b32f6ba56e86fa1",
    "3b7684900dda04c7d2317e3b0600f109bf6c597fa4bb7c445a274bc70c4d243552b4769895551c68180d3c9fa708882e04cf1fc7272691068bfa5817b28f5319b06cf73269cc6ce85521dd7a63ecb559",
    "12b49b150632eff934fe24168c52ac004b142f27a62aa608a9038df348b2c06342938ab243f6b355a63651fb8d1d1c100922be347215787c36c7c04c814595b436583fb93a45d63c8a6421b3632f23d8",
    "8d5ba2443ec36d86da021265295666acb0d1a7d1b5c4dd6439ef8909d9196a1de5a05d854de8a9735da2478f50921cc31ab4887e3b31445968b2382b3aea197debdcc8fd962e20002c43cab033920756",
    "d89423ac113bcab9b5c7709605046865b0c6a83a64157ffbf71fd5b7b2f891c54ac9a9153c28db56953eb22ed2e16e86d00f3e8362363ac891642f027ab6c20c878ab383baf72194ca35d4b712b15a05",
    "3ae7869547c7a37692467925a42a3a3928b3f228494de8a7c42cb24640470147c0f4698ae5d469a09483a39aa4cec7987c26453ee9ba600a97aa24163b2c488c8717c3308360273b9ab55e3177b6357a",
    "91e068a9fbe96fedca9622c10c748158abf15365b00768d6862c65b2fbec346d1c2379e1124dac6b5b91c2acb85d33506754f03f35b46729f98240e0adaf5899347ca91f91bfed2047dde42ced8730af",
    "857a26b31b60381250ea8ddebb18ab5a83c0e150dbc77c6ff5064100b5c2051deeda182522cea510a35771a52e204d951ab23111859a2a02e9a5024a4c53ea64906253a76af0c6cb5a32e74676f82929",
    "cf641c19f9476eea4e6bd9caf1e4cd9dd815873b05fd331c12a4a30dc4cc514b7ddcc108abc92bd6c5c237814fa6e88b8a16a42a53a69d6aaf87626f11844286a1cd1a9ca592f160100b342712698dbc",
    "2d0976baaa4229a7ec7ab2f63596d5b608eb94151cac89cb1f11849917a1106025466873b39ae70164d42da3457cf19a7e2709368a205954a941bbd8946e021cd4d08e58890e5444bd8c77899a473bc7",
    "ab39b7c34d2f2b4bc476a3b714868c665db462acf7ac9829205aafcca2decca00845a81db061ed7c715f30accdccccdfe68cc6752afb874850dc405de07c467c4222443bd9e236b20c8dd967cd089302",
    "1b10cfeee6b44625541767adc1638e79064156668ba82a9f13c1612e48868aa92c8a9177fbe6c756413a126c45e5c6c2be4a907ac127fabb95bddba1c6160f8c91c792858fce963363cbbb2b6b177cb5",
    "95fdf2553649437560acd96490c51b708c09c1ae0f672cde39642fcf7928c4231e1bda16a374029f5522503bcc047350d617d503215ade6d64b8b4ff657a3c615c201b0371da3c7d5b3d5af81c657638",
    "d79601daf3790996f8b7383de3627f0695681e5821749063ff9e5ae527a53d7ee260c35e9dc87fd966c0c06ee37c04b8aa4657bb8cc35d8680ca80a49978406104ef2b1d0b077a318471b6acb951417d",
    "7e46ca877eba965227706c5af12792b848a33e43f70b0f766fdea4190c3d9fd5ae0a21b926f51592cc1de0b2c92f6645baf6e527c844ed71db7e40301388acc4ad031fd8467f78fd42cb999c92cfa1bf",
    "550001020002020001020014000002000101000000006b1be4d4000000006cfd18540040683066023100801835a2d5f2443885a830c7e1123829a01c6400bcfa459c7cf3d8fa183900df91e942963c21",
    "a0baaf9647f67b7f0424023100edc9ed5882a2bb5baa1d983055b31471d5e2f87314fc79da71e095f9e3ca55e3761c6879187f697ac0d2cc1da0d432c20040673065023043eaa95f39e0da7aaee91ebe",
    "23af320b468263b8c24a181938504d1a72188ce0dddd79340a637ff1ef84206f5b97cbc3023100c0c1af7278bd735478f51b7a7d95ae2a8f7293adf850814fdc07c93155e657f122a5923a0b11102deb",
    "e40707d64279dc",
);

const MLS_COMMIT_HEX: &str = concat!(
    "0001000130ba29c37d2393114c520405df45c3d3302c9c10af2010af0e721641540227d5847d7a39fad207d4390102684d79d78bbd0000000000000000010000000000034e6601000100010014468131",
    "576c5c0c3656ca5bb3c09a2d5154ffa77cf1d22bf53403fa7086068b43cbea5f7ac1a1531aa6a16818f557c888221d169636100a5e13b9c5daf3479cd709863631835589264b443ed917f8e97a48e52a",
    "c0cb8599311771a53625459fcf76a65fe21198c3b69f9123628753ff4a83072b5485e367136778da027cc7eaaf4782b2d9479b1eb79954186bc14cb667290b4918ad17092120dc50fc7043e4b77f35f1",
    "3d2265caaf2bc380e1105f17b09710c5756522906b09dc613c72e60f2ea89cab930b82948349cc8023fc2fc97485634249d896024bda6e77c0753bec56bdb11aac5592fc19bbc31471e808276811946f",
    "7c01d162209afc961b06be5fb5752f8b4a01a28b05e135083061855c8c40a8077bfc3767496c54c14ad224bb88fb2771e414edb47acb8545b1e19e53290bcad86de19aa58d12a760a7c163968de83716",
    "db5a4fefd90f04552e0947c736f4a71b4192b4cb389f3c3a96c2639b459b20c61a8804ba450323572cb186ea105f59b3dc0cb1633b20a40c067e8cc5f9d83a9c6632f10663457425847461ed7aa83b00",
    "a71bb7a67210054ae1a79d44324d182dd8fa8234f6363e6caec1a7503da95e27d5c872ac0c715bc511d19f1cfb8ad8229541ac29946587c7802e0a60b5bf025811a2455d65343a5b00e700bad89bba30",
    "c5691f737a5f498b339c9f83b139e66c16c4c46a7d140ea6c35bd9880a6859770dfca2bcbc0124b63feef70b8f5b77e056b8f4d11e2a967be1a04d369064dbb87e6b087ffff70ef2a706a586c92c622c",
    "a2b08609643a7a32a35a3c516ce66f0fb39edeba7c553564c78a3d851028c12178f3179898c41cbd6878dfa8a9214b7da6e79507b3742da757c9cbab67c063320977c984bc0505b4cc547a98550d2d65",
    "532b56197d972707b79f857bce3391a9bc03963c023997d8300bf682262a6bfeb6278e1aaa7c036c1a8697b46061d83b7ba0e8ce450c038caba55caa4b737204c9b2a666bc7bdd2b31da940646e73c2c",
    "679e14da9842ea766914868a63431bd2bc5fc4a134234c53494871951125c3adb7c542f9923f133907579bcc3c684db5b56873b88f82e79f0de1170c66806f8755a8d2ca1c0c5209b42d3f554e91d6b2",
    "95ebaba5623ca8e697f2410436d8a6ae785add776712370909e7af608724ae415261d33f68f06e112376630b8cef1485d07ab6a1b3b292538089164871db611cf26cfd117afe1991020c0aa63abe26e5",
    "637fb36de193bd1a8505ffc5b64597bfe7a12574e533a6f89799c10963485ea6964cc5419e1508390d9bbb70a1a66881839e7106eaeaa96ca10d039701cc4c234dd98d9556aa543730db7674f14c4f80",
    "92111a478427907b6e648f92b068995850f4b04c822602bf962a44d6462a34075371b0ce92074e4568802954c30c6ac564a462592f25434cb47c288b31427ba86e91b4c9c35cb98771c96b73c0f7c209",
    "7db4bfbc721f254a98d56758b9e11908756a4fd86d67a5b806b55aeee385eed926ec21485eb6b7c298c4befb95638b70d89ab82435cc97b9cd7afb55e35a28e507a408c16628e54990493a2fd27e0b19",
    "4ffae06cdd378e8ce43fe23c3766874cc35a9260f445fdf0ad7bfcc721e2c24d091701845f21f5b934fb37fd4c736f2ca6661ba9df1ca0d2e5b3f5d76f5d83add5009fa1442b8e2b558081b70dfc8ffc",
    "fcadcadb8c16a9640c081c0b27461ac59e844206cad922e267b1a69a8556c9aa3429301fdc4d0eab74d59a62db97cb3f49cff07a2bb1283d32fc2574b09b19e0074bb679c6942fb0e4c074f78ac11666",
    "4aa4cdc2cb4b2fd96e46c3aa9b507807913aa3f11a77957f37e44044ba70d58165ab397d4bbb56415badb495a675f656f57558e39aa00aca4e314cb430cb11e9dc70699cb2d5069020c320ef449125ca",
    "5e2085cd2a512fab679b092cc6f91a832fd2a6bcdc1c61e7093613046282c5de282e7f285b672766f2590026c33c1ffcb78a8b35a779a7c36bca6bc4bb3d62a3990a701c7c33c2e8966e595afda6bc85",
    "a73a2f493620c58b9ec5bbc0a626c48bc6850b5bded4aa1d7939ec653340323abfc62b03e55b06e3b68952958f699fc3ecaa713622097ca7f2dc84704b7d3e9b79dca9bd651a193f47b94cc0c7d7bcb2",
    "5c985309906f4f6227ed945acf2001f28690eecf6399b5ba434077713e9bb130b3430e9fa05554c18b9f2bcec64c3c044af30ef47fa270c9b51444658fa5bfc4cfecf03db3bb5949faf321627ba13fdb",
    "774a564ae0d5df2eec3bbd0e38cdca159296576f474697682872a13ca984312a907e95faa3a8492c29bbf0b90453d34e27f7321bdd322d288b255c7801facfec46818f70274b41a01d910a9adc55aa6c",
    "cba298b8d7d96c746918865b4fc3c27cbbe5989e80c379ac6626d3b4677b35cd4289f74c972dc6834c00b1facb2909f94653c6be6109b74d85a7d4203af7259adbd4921406a1ddc15a71825753e43a83",
    "491a183a9841753ec02ac304c68a17292fc9d29023e115b3209621257c409bb18f17ba66e7b655b613692407ecf73ce962bf85ba63fe4501e5e92a2896558c01ce82a10c3b6bba412104ab210c902a34",
    "52c22af7a88ee3b5283bda0c5dc3ad02b0b74b45b05c362d2ce63c068515ef980f46502e673a2c2e3861c8162068e26c4eb362e0485980b32dffa758dcd4027304b1f84a766eaca0fd279d0f413f43c7",
    "ac0a1754e615779a6395b982a27c5b8710e4ab6ccbb02f31404c267ad200570c098ca3f55883cc920220031e56c8596530b1e403075c562d3989252a4fd73c941d30bba9670a9aba02eada616faa9acc",
    "6a919d108d3954ae3e1b3dece57337bb071705357eaa39d47678fe0b5e57c30d637273723b462e43c0701a46a12624b3fb851a82b094a186d7d46c81988999e946d239b5616101305086188aca0fa369",
    "1088bd9063a091099a545371916657aab081d020000c341fbec388f1d66454056dbd98ade5fc9adc3004c4bb79f0b5bed40a66b43629d0332438663cbb6a17839c9b54343802190aea415fe22b20234b",
    "8cd851b4c864c3ed172b72f72da2a42e0f367122e6457f49ad51859dcc86a53af45c65936293ea28118254e01a07b7b3ac0c617a63c8990afbcd3d611084d70a53f51a432a0bde8b487424510a5206d6",
    "65a6d9c982baa03ba330c90eb0a8b066029330a9866c43f49b65962999bb723b20f00053228cb7d5b9bcfb0762b26d0e127592326b2dfa4c0fc14c206b1b32f6ba56e86fa13b7684900dda04c7d2317e",
    "3b0600f109bf6c597fa4bb7c445a274bc70c4d243552b4769895551c68180d3c9fa708882e04cf1fc7272691068bfa5817b28f5319b06cf73269cc6ce85521dd7a63ecb55912b49b150632eff934fe24",
    "168c52ac004b142f27a62aa608a9038df348b2c06342938ab243f6b355a63651fb8d1d1c100922be347215787c36c7c04c814595b436583fb93a45d63c8a6421b3632f23d88d5ba2443ec36d86da0212",
    "65295666acb0d1a7d1b5c4dd6439ef8909d9196a1de5a05d854de8a9735da2478f50921cc31ab4887e3b31445968b2382b3aea197debdcc8fd962e20002c43cab033920756d89423ac113bcab9b5c770",
    "9605046865b0c6a83a64157ffbf71fd5b7b2f891c54ac9a9153c28db56953eb22ed2e16e86d00f3e8362363ac891642f027ab6c20c878ab383baf72194ca35d4b712b15a053ae7869547c7a376924679",
    "25a42a3a3928b3f228494de8a7c42cb24640470147c0f4698ae5d469a09483a39aa4cec7987c26453ee9ba600a97aa24163b2c488c8717c3308360273b9ab55e3177b6357a91e068a9fbe96fedca9622",
    "c10c748158abf15365b00768d6862c65b2fbec346d1c2379e1124dac6b5b91c2acb85d33506754f03f35b46729f98240e0adaf5899347ca91f91bfed2047dde42ced8730af857a26b31b60381250ea8d",
    "debb18ab5a83c0e150dbc77c6ff5064100b5c2051deeda182522cea510a35771a52e204d951ab23111859a2a02e9a5024a4c53ea64906253a76af0c6cb5a32e74676f82929cf641c19f9476eea4e6bd9",
    "caf1e4cd9dd815873b05fd331c12a4a30dc4cc514b7ddcc108abc92bd6c5c237814fa6e88b8a16a42a53a69d6aaf87626f11844286a1cd1a9ca592f160100b342712698dbc2d0976baaa4229a7ec7ab2",
    "f63596d5b608eb94151cac89cb1f11849917a1106025466873b39ae70164d42da3457cf19a7e2709368a205954a941bbd8946e021cd4d08e58890e5444bd8c77899a473bc7ab39b7c34d2f2b4bc476a3",
    "b714868c665db462acf7ac9829205aafcca2decca00845a81db061ed7c715f30accdccccdfe68cc6752afb874850dc405de07c467c4222443bd9e236b20c8dd967cd0893021b10cfeee6b44625541767",
    "adc1638e79064156668ba82a9f13c1612e48868aa92c8a9177fbe6c756413a126c45e5c6c2be4a907ac127fabb95bddba1c6160f8c91c792858fce963363cbbb2b6b177cb595fdf2553649437560acd9",
    "6490c51b708c09c1ae0f672cde39642fcf7928c4231e1bda16a374029f5522503bcc047350d617d503215ade6d64b8b4ff657a3c615c201b0371da3c7d5b3d5af81c657638d79601daf3790996f8b738",
    "3de3627f0695681e5821749063ff9e5ae527a53d7ee260c35e9dc87fd966c0c06ee37c04b8aa4657bb8cc35d8680ca80a49978406104ef2b1d0b077a318471b6acb951417d7e46ca877eba965227706c",
    "5af12792b848a33e43f70b0f766fdea4190c3d9fd5ae0a21b926f51592cc1de0b2c92f6645baf6e527c844ed71db7e40301388acc4ad031fd8467f78fd42cb999c92cfa1bf5500010200020200010200",
    "14000002000101000000006b1be4d4000000006cfd18540040683066023100801835a2d5f2443885a830c7e1123829a01c6400bcfa459c7cf3d8fa183900df91e942963c21a0baaf9647f67b7f042402",
    "3100edc9ed5882a2bb5baa1d983055b31471d5e2f87314fc79da71e095f9e3ca55e3761c6879187f697ac0d2cc1da0d432c20040673065023043eaa95f39e0da7aaee91ebe23af320b468263b8c24a18",
    "1938504d1a72188ce0dddd79340a637ff1ef84206f5b97cbc3023100c0c1af7278bd735478f51b7a7d95ae2a8f7293adf850814fdc07c93155e657f122a5923a0b11102debe40707d64279dc00406730",
    "65023100f4352753e8c64295c3377c860576ee2aa98029b62c9f66d2aee39d3ea2d128491926897b5280ab5cae4e50d82d43416f0230491446d9598b49d6a458054755665dd4396f768a7c94f0dd02b3",
    "e4e12697ef68d1757175ab13fa626b2ffbecc2c7a6d73045272ccef51bd7856fd88c91767c9a31c217736a2618682b50e778ae4bb32eaadf1894aece2fad8a519ad118eb552ded309bf2b6d29cbe9a62",
    "9aa71392bed1034476fcf0376512c803ca9acf45655e7cba6ad738237d7ea2eafd895fd7d807d6a7",
);

const MLS_WELCOME_HEX: &str = concat!(
    "00010003001446f930dc00f1cea31920316b59b77b36a0965ae2f07c69c49129dd7e7fc8018befa06f89e47234d36b1e8e8468be832d7c96a0468100ce4ec73187e39dcfac7e4be19007fcfa128a5d99",
    "109b49017c9cee6e37e1ae8251347066ea9633cc3228268c07b4cff258a81ba0d2458c70bc1550643ed5be5e156d0d9e30451781406b265352a828192e051eee1be1177c51becc33708a546a0e802d64",
    "f9a763fd8dec9fa225d9fc6a128d92f29f3d4ca70c257a0c442abc2a7c485b69df27d4982c015156fd1730767e795c37d2e724fbd31f1ad838afaecead569b8b4d121b71d17cd0b081b660975bb47ada",
    "a3c9c70f4d5991ba557dc4d589b21ab184c97312762f9d0adfd57d7168d94261c4e3ea0bf771a1271482cdb7eb377db941b7f0bff68dbc8042cf296de71c07cce85c8121dcb5a563dbcb30073255c3c1",
    "3699d1428af52045e1121dcf95983e1b8f7e2657b54e1eac7f85fc83b3b1224117efc90983e38aad9bb8dacd5bbe35ed8c2bc6e46c8cbd4520870ce44a7e67364b9e0c52532d8305564fb671f5d41e4d",
    "5fd08a7b9be58097d4224548d6acbb762a59d96421e28946446239ef949cc0da42dcf1ad9d535ac71eff3283b8616edac6f8f64dbe4994ba3c5c85df098039fa1995c8648e74adf4acf81ed3e6b45799",
    "f57c3acfec8a2e4c53ffeb6485c3598802feec326ac3550141ef7c434fd7046da69b153640a7f8aa31175a471ff904d645ed71566692880ce0ce2c52275f7d7a683cf4a18eae75643cadf53a5b768dd0",
    "0d7a1dc1ad2b5e8c97d7d721cd231b628d51eda4296fbeaa90a5829f177ede1db89424c0171adb64651631bb1e3c26dcef42e133f0a9fe84bb3d870e6a11bff59db94849d9c2b67571dc057cfb810494",
    "ce95eedd1eae7c57f159372800942188ef374f22a54d5b8213861f24835f113edffa16e34c070cbb0becc61ec147a598919f94615196da35229d3ab9a891d53a55d28a2fb6aba529cb48eab57bcf0134",
    "2777f1be02adeeb8b5fdbe0ed1c07e858c336114be3065cd75dac78d9d66c021e4f6dd347fbd650c9e68c920ae245ade902b3b587f2983a1f966547bb1f29770ae7dc5a956e13a805f6422099a26ee7d",
    "9be8fe1c28cd29cfc5e37100e579ed4137d4f1e62c27780e20494d730094ef2337bc6bda69a2c9e80a31ae5b3ccc93555eac4330ab9e7d0d03d01840698d5b47daaf8a3373d5f5c977d15f1427be7cf6",
    "ef8cc227cda0bbe938cd5aa4997dd080b499604c83ad562df58c9be30439978d613a1965c376154da26035e854acb83918d31c517ada7b4f32d7b8d282bafd94dacde6818807eb65182bdc9ee531a126",
    "a32c46446f16c590dcf0fdd0aca359ef5ceb05d6d6057c185841cea58fa48660c9a002d4556af76419202e37ae0c5e185a3930a715bbf9d3e1724e7ba68bd7bc88be0f8acbb5fa0ae7f528fa60bbb88c",
    "8be3fd1ac8a3b66fb417e98dec6a35bf13c02d72d402ae516b962ddb0698b4b51b38b6fa875dbc9d3f6cbe88911184411eaa113325ab04dca4f39c795cf5e92b04ca0f98c6372c5c476c533376f76b95",
    "a4a8d09a7c36d18702f8c267b80ab5f58f1e451c7f7eb2442632fb71a8b162b9ac49681b5b9cccda71f94bf6fff2b36a7d474b90d05b74e49b08dc95ecc30d01e3af6e685e8db14c4d43fcc9ac25b97d",
    "af169a667c6ba3aac19166594eb560143413a6672020d1117f1b37a21d5d0c790e60d5d6f9bcec306872838baa220ef84b5530de5ab99e1e5eb902ec4abec2edcdabaa22ae6b95754d81c08c624c8f36",
    "5668e1c9ce05e81eb057e331459eb2edaf5713ffa992796e4836b4998566e577152864ed32b6f1a5f1cab4798cce4a88cd4b1b29cb0551835de0d863acfec5ea50fa6f79071773edf881de63a68f1d6b",
    "a2b271954aa1b4f0700728a0de36feb09f3ab5bd485c8ef0e1fd964e7e616d8bc2b10a027b81d0bea65d4b37cd74bf29ccc55e4f454abfe7d0c158036ac1b60613d77d7d4ffc9c63af9fb0f366972ba5",
    "e7cbb5855bad9c2b6589722d3cf49c89ed4c08c795ffb99037eb378400e69ca05229f29707eb5ff530de33163ac0041b6f746d4dda36c82278505fe10e5c7cca6d4e9400631680b7eae32ffa5ec11fee",
    "896e71e3194a60d6063000162090261cdf5d0ade76ce12bb74bfceb6b184f37cf3b34127e368448066f97df0d51947608959a57b0f295ded0adf66759ec1f07275cf182b2ebc20acd9fc8d56d067c563",
    "03ad7a26aee3d01ef0de4727b4f69899de53b4a9b945bd94a4957104363b6e372b939fa1fd1714b29ca8247c2de2839c8a97df429fe20cec9089955e7edd94edd360bb24c1de3dedcf86c05780073b00",
    "61e715dc17bc7e0ac4ac6b6ae09e60b260ba36c5db5c1096a52bf74a5c5513f0ea1c875a79370234a25b486840432b9edefee2c010e4f4215612fcd8af20a6f3a89afa1f2b1fe76861dfd48b1802ed12",
    "bf8c36a0487b2bd8ae3b19b1629ca3f721e6762b6cc624e71a30af984ff895eb67503de4814948feaa814c1a7f7a59e4a6dc578d2dd456d06a5b32099a3c1c75fd1df4322de17aa14fe9b7ab6d1c94ca",
    "3cfb7f24728c2157bf5bca7197bc0fcf51f4eb10878e102246d267c29b76f195562b1f566e25be8c325a7b3e262fba5ef670bc39fd694b242ac67ee5dae64bc9cbec3612425e405e7fac78b3842c4818",
    "50d59c5da53aa9c46af584af1203eeefd9e557373298df76b922dbee93e2944a74c893ec0b392768d1b2f85dcfe9421cfa508dea1925592e7ac96892c73ad3a80a7f0240bbab71ce039372e734417c90",
    "d998275f52390428fe8547080678ef233a7d4e9d576ac06ebdcb171781a737c6cafeebe33751c490f0dc9074f0ecbf0ca8ba9acd9698d382a7bf865bef2718e338ab7638e4d323854b76ef4882c619e8",
    "88b94969d1370da2251561545c9d98932f11e7ec9562ee82b406913a8eec87053078974769a45c64d138d0b0f5945e7dc835c13447221c47a1da8d5814e225a2a6db5cc5b18877326545a4e19a2c1ea3",
    "f76e3a44e335b27c16fb4828129e38091ec4f2c66243d07ee1e186a245095edb7a3d054109463269222f56c5e302cbfad737eea8d0921fb88d1ef352a4cc376521c4e820e3605614a1bf8bf75c207e46",
    "8a510cc884ec4c12fbdb86588c08b78e0632919429b6d39cecb04d321bd4662fa81e50b47f5a50e981a062b9625fcd4c400fbcabf107e5a2c20078f6b62d512c0e0cc48536646457fa50501de476f741",
    "ad323389c8489fd0c68ba62f14e86f568ae04c451fb7cb6cbc2e008b2ccdb2bf61292b2edb98d1e22e842ee5156a6d9a5f67a10b11b31bd860902d5f08685e09a3a0dd1c1f55def1a868ed08cc996f28",
    "7bdd6df305eec6bb73c815247f46bc9eb26e4ac1c657b3c0e6c58948039a136029c111151bd7a1daa787afbfe0e85937a6c7d0a5755f4fe02d54fa960afcb169fd6be09b2d93af73e806724246b1ee6c",
    "3e5004fc5e84aeb6358044a2d88ce45d4f5aeb0d89562a3ca8bccead1418c6c3745eed8eebda9f2e51ee7a12dfb62ace8c0e71fc297f1ee123c274ea69b1be1614c8519a41ada350195f107c8673ed49",
    "342e1ee4b1bc1b06cc41ddd3eee08f7b66c06ba745942e48aa3b0bda8f6ca6a0bc1ed6d275e11ac959cef743d886f44831329c03e1043a52948cae94de88bdc16f7f01557d89b4eb50eb4c9c9daf2bdd",
    "0c088eb1465599311c5e9981aac46efb0f01ddbc37487e67ecf50ae6f896fc165c5ba44c59cc0c8ac360e99c6f64e9a77e32b49a143dd94e46ee14fddd5b552f8dd5a1dc707960d98ef1d892c4e00160",
    "e1509b3956bf262da37478040fe35434f75257111eb559211b80ba7dba3ba2ea58577578667d3928be5057ac31dda411d7f0c0abae0a93acfcf6e197675944882df4efdfcde414b0466b0dff2d7fac7a",
    "3a9e24096b613e4bc24bfa1921c3e13fde2f7679da2d385eba28cc77440dbb8d66196e5cc494c833a5ac4056c9f4aac0a47cd9e89ee20dbe7d0f09a437757559f241ebc4277dcaef7a20378321402821",
    "63db8f914526a78e777aafc867b73886efa8996d6e118ff5d6b9445efc0a195353334bd0d578a14faf5c21706ba2777906c33d80b66f8e85ff0657e38f56d462558003bc458006e15407c4a97d2c68b7",
    "aa3aaab915f9af7393201aee85daa2660a73d002bfbf852611dcfdc1c4305c03110781eb53f391f0dbfa78509398bd00be76263023e8c7246f8d2388856cca17fcc4401e5f5c2251d9d33d2e08cda449",
    "558103fb1654a177a910e875533cb38dc395cf861f9d12e6484f3859ec64bdc31c955cc8cecaacd0c04a54b5a11aee3b8e5254183377bee6e0744155cadcdbb600293dc8421af0c659b84a6af900c488",
    "be8898a1cf4f280b322494d01b6acb63e92cc44ce9f99a88bb7fe4220178434ce33bdf9d5668d63e1c23fbe69176be0620edf6acc7cf7f559fcaf9c16ba8c0b894b2ab27b99031fe07b974a595003c12",
    "cb61caf3de16ec616914be77c2d6b0382b7ffe5f3baae7fd96d59eb54c8e8266370f5c6846f2f01f8177b0eb1f3e961edd1fbab86664d0a8988f52e2739356e293fbea39695434d756b2729401d6b413",
    "ad62f0940d51b058a92ce5410bf2241031dc896a0bf42c4e001b5c06532bfe201fae60dddfef2e757f60e2b344d305aaa133ca9e069fc2008b5e29060b6e7f87b80f56975a6957ed7f81692bd48b6e2e",
    "855d3bcf6300aebc1dd69fbed4ed87f80b6ddfd9c4607bdeb3b092a93edb6e80d9b5af4244c53866ec75631a9bde94dab0487a85fc06c25ec80a839314f83549493dec29d99c3038d08cc9c26c2c3328",
    "0e76036d399a0537de848608e258f42346d3d8eb2f21a99b8c4ce8f6aab7969b2ac7d1df072df27e2efff1c5b0408806a25d56f29c48afe072f1c4040cc50be8242fac62ce3c48f825d179f981a50b57",
    "2e795c6a6567362ad6cb32540a3d9dd79a7c436731799c22da0f957516f6d89e600de60790b6554209a79df838ce8617c935c64c42f7c3b809b3546a9e45807362a83c29357e3f73b65f6b2872ec0701",
    "dfb38898b3990a5a48d5a3e5ab4a21033c4890ec93a44284acdc270580afaf78f39498c2d742706a46c0a54c34212168846beeabaaf8caa17465f59a27ecd1f96b90132fb516bac7dea3f83d6a407d23",
    "f4c106c47f76f9a298a39daaf8af2be26b298a8f1f51c2a35dde3d026cf6cfe7d48758311e047e8fe947859ba829d085fd2ca82d13ef763986cd1e2848854c84e7faf218a9f1653eba3123e15abc1704",
    "d66218a3ffb8ffd14e565be2ab0fd363761e06920e51932bb5ea1032585becc9b89bd2288f20dcfae00670b316a8ac3d6da8850586f445cdbe4a7098b46cfa8f505a25e1effd2953b012fce387c9f6fb",
    "206d8fc1b6ba034156392b17853628cd412c259f1d075379be6cc08fd8fdd5a727ed41091f2c4b04279741dadc7fc7a2e749bbe6da25d87b796360c981c9f9e8aee71b56ddf636d870d51d05c65da4c0",
    "42e6597ddd73a29c973b3b945b8b2997aa0cc5b93b894d9a065b32cd9cedd7742746908863eb026c3e12576b4717ce4f8912838d07224ce6bc84ebc1f1aa7b39c3bf23ce9c9397057d8e298eb047794d",
    "0ff17571d43b29223c0b77416cc6cf382e2e3d6e0882c0a14fe33c115ec2d1805cc41d8cbb8a9690d302db7f52ce9e9c65c2b3235d863319802d2b61f207e18d0d6386b66eaf03c257605317768045b5",
    "ef8caf07a42ee39a64518a876014d8789e55bb3f80db6c86ab7ea3df8f485231b2684073bae85bd744c200925196a5c40d5432814ee7837d429e204883dc3a693d01f633e048a7301ea81b806a2e914e",
    "ab979a383ba0a93c6078414a7569a40908c6b0fbe0feb5dc68a8100afa36ee07fe43e142e35f5b40bcd19c10010c5fbeca93a3c25319b25871086713da5e97e909eb37c0c51523122ed62d7d2a66b293",
    "6a30cf33cde28aeef0c45beb63d9127fb471298430ef64bae741a700c1d88d7c32878512811e91f30aa97c6165c9a99fb95b6bf5da638316da3d1207ff5ff60549d7c53c14bf07775d74167f675dd42a",
    "d4391966455a9a5347362c77b0fd78064a6b76f74b378db89493f42150a87b12eb9264c0ccb1b419d1b660c6b0fc5e93f586b35b16837f311d09bb27262447178e63c9645366ac6830941a80b6552f34",
    "35a8f11090bb5ded728cc37fda1acfccb584e2b1d2a69d7c60d9a05dbe8bb574d66a0950c6a986150ace17fd5c57677550c358e1cf56572964839f86c32df462739d846cb0931d48dba0d36294c176b9",
    "32a24d5155ffc5ce38b3aa80cb3b2a8359176b36c693963b5afcd4580aa1ab71ca37715eb1f5eb070166b439b32abce7595f29c6548b0430d5160a15b34f1ba722a3285fa010cf14fcc3d92905842fb1",
    "77dc0290a6c5c1f81822512bdaf14219f9e1b754536cfd8e10ea2cc3d88f54d001125dd69214a874f7dcc003954f58a86d45b763c43037e0bfbac3b3ec95923cef8cb513241cbebc70c278ccac4c1694",
    "e4b523100351a3b3256bcfd588342488dbd3790e9160f95200ade44dce2994ae7c09f720be30e0e09d5a67f4ede3e4e612d5e17c6ba5fd9df6af9c2fdff4833c5b2fe17d3a13a0ed605e19d0473577a1",
    "178a077ca7460958fe1c57e01a388ecc9b5bdf7256fa993c43472a0e8ff9c4d2977e277d6e79c149de31dcec7c5f99f8e8100e8760455f4c000a8eaf6fa8da99ccc638da11a17ff96a323beaca6452d4",
    "81ecb5b0b21e2557bc654e56c17dd43f33ad8418e4bcbc9e3dd09694a97aa1905dabf89badfc66f34ce958bc5946752999243bd03b12e11306e87bb62df44770b47758c4ba478920b30a401aa119c86d",
    "4ee95efb78127bef076c1f0c19a9f9712bd5d053794166ec55d83aa3eea8e71a0ec3235fd6b8264f17f7db74e591a64ba08978f9a06fc84dd05518a0559afc8e139a02498fec4b6cbde9078c0626fb7c",
    "fadc61052931f4844f46340b9618d16246fa49bcd6a64b507af8ff7096a4a240dc31063f1644115b1e7d84cfe3adf5e88115b0f1cd9c3610c8ce07804269e28d4190d98a408676ba0261665e5fa7c8c7",
    "30903cf79c42655f5a1e8391362480db88d676df9a23c0b54879acaf6f194385b1f3fd2dcad3c281be876992635c069e3381f9d6b572b8889bdf8748d80ad86486ac85d22b8c0985aa4962d388910876",
    "a28ab8cf007c0ed0d327ced6f4213d90817ea9cbb6847df39ba1a6740da411c9313df0a53484a35bff8f273493289d8879b874ace3b076bc334ba27ffea093a32bcd51320979017f3fc074fb2639e1d5",
    "27d7344f66d4f24ffbf5db08fba131e58989243c554fb80e1a64d8896ffef15d3ac82257fbb357c6f3a499af97062307b9a5c3c7e9a84211fbf7e5c458bfa815aa431c3dac740d9beb98fc9e2597066f",
    "8ea4cb6243d7ba54d05a2eb2e5c414bb7b24e8eda331f161ff09b49bed4446fcdbef8b4447093a059a97047240e6cd726a16fc1b457372b822e96cc932769f5bafcfd1eb6e4d6f85a92cc3545164f53e",
    "6589275dac966bbc255d81fba0c590f94c4c005aa9b0947022f2f3d7e9b99f56f7b20a226a5dd64036cf1976907310b6d74c0a26acd7b2e626ab9f04a1e2e41ee379f2f9a1b4af8772124d61830ca391",
    "e7698a1dcd485c2fb0c1d62c577086788c19d27b0c159d4a417a777f0b806aadee7570052fe07104aa482da33382f764edaddba85bff8fcd8cf3331e5899ebedb34736a887b2802305c5e22182942ba3",
    "6dece145140517875d8affa5068424f567b4bbb812b9edb5e671ad0bb98c9862b84611ad6dd1bb6bfad43ec589843353e2541db1bcecf41038ecf5f73a145fe4249d3de469fc08f8e5d3be19b10e6e02",
    "6252a11ceccf06f4d687c9867e5f554932d9a3bd4412c7ad10338e4f7a2dd4d857236b82541559fdc09b6f16a4e19636a37b9d86d04b18ef5ca8d4cd41b46abb4aba43afbad1a52ff74d4cec6c0cc8da",
    "fb29b4b50e0d497d433a84251732aa03677a568e95315b6c918230dc8712b754f0fb579bdb734058713f987431c638ace83cb37ed285544fe1a7fecab35ef5cd3210057de89d0d733024e72176f6e467",
    "adeb75e2925c8114b67766f811c47c7731ffc332531c42cf3e65f84bb3fde9b4c2a06aba6ea23b9ad8cf3819814c956bcbf9bbf4a248e0e4c68e3d097969a4a9ec6aa9d44423bcb716549fb010d865ae",
    "effca2fc43ec6f3122cdca3424bfd093f735a54bd04bd98232f2ae6c870d98d25d34e6b26c581ac72cc2c99098ec72285d6ae701990df5e9efc04d1a8211303ad22a1c0f14289991051b87b281978cdc",
    "dad92e4eb5364cdb4aa3ef38c6ee589264a0b1090aaceef10981b88647d0036b",
);

fn decode_hex(hex: &str) -> Vec<u8> {
    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("invalid hexadecimal fixture"),
        }
    }
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

fn mls_key_package() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| decode_hex(MLS_KEY_PACKAGE_HEX))
}

fn mls_commit() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| decode_hex(MLS_COMMIT_HEX))
}

fn mls_welcome() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| decode_hex(MLS_WELCOME_HEX))
}

fn v3_control(
    kind: u8,
    slot_id: [u8; 8],
    sender_id: u16,
    target: u16,
    payload: Vec<u8>,
) -> ControlSignal {
    match kind {
        HUSH_FRAME_PAKE_OFFER => ControlSignal::PakeInit {
            slot_id,
            room_id: ROOM_ID,
            sender_id,
            target_sender_id: target,
            payload,
        },
        HUSH_FRAME_PAKE_ANSWER => ControlSignal::PakeResp {
            slot_id,
            room_id: ROOM_ID,
            sender_id,
            target_sender_id: target,
            payload,
        },
        HUSH_FRAME_PAKE_SEAL => ControlSignal::PakeFin {
            slot_id,
            room_id: ROOM_ID,
            sender_id,
            target_sender_id: target,
            payload,
        },
        HUSH_FRAME_KEY_PACKAGE => ControlSignal::KeyPackage {
            slot_id,
            room_id: ROOM_ID,
            sender_id,
            target_sender_id: target,
            payload,
        },
        HUSH_FRAME_COMMIT => ControlSignal::Commit {
            slot_id,
            room_id: ROOM_ID,
            sender_id,
            target_sender_id: target,
            payload,
        },
        HUSH_FRAME_WELCOME => ControlSignal::Welcome {
            slot_id,
            room_id: ROOM_ID,
            sender_id,
            target_sender_id: target,
            payload,
        },
        _ => unreachable!(),
    }
}

fn public_context(slot_id: &[u8; 8]) -> Vec<u8> {
    let joiner = JOINER_ID.to_be_bytes();
    let host = HOST_ID.to_be_bytes();
    let mut out = Vec::with_capacity(25);
    for field in [slot_id.as_slice(), joiner.as_slice(), host.as_slice()] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out.push(PROTOCOL_VERSION);
    out
}

fn host_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4001)
}

fn joiner_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4002)
}

fn relay_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 3478)
}

fn victim_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 443)
}

fn attacker_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 6000)
}

struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn cookie(&mut self) -> [u8; COOKIE_LEN] {
        let mut cookie = [0u8; COOKIE_LEN];
        cookie.copy_from_slice(&self.bytes(COOKIE_LEN));
        cookie
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RetryPolicy {
    SizeAware,
    Fixed,
}

#[derive(Clone)]
struct Outgoing {
    route: Route,
    message_id: u32,
    message: Vec<u8>,
}

#[derive(Clone)]
enum Pending {
    CookieRequest,
    Message(Outgoing),
    Flight(Vec<Outgoing>),
}

struct Endpoint {
    slot_id: [u8; 8],
    sender_id: u16,
    outbox: PacedQueue,
    reassembler: Reassembler,
    cookie: Option<[u8; COOKIE_LEN]>,
    next_message_id: u32,
    pending: Option<Pending>,
    retry_at: Option<Instant>,
    retry_every: Duration,
    policy: RetryPolicy,
    timer_resends: u32,
}

impl Endpoint {
    fn new(
        slot_id: [u8; 8],
        sender_id: u16,
        link_floor_bps: u32,
        policy: RetryPolicy,
        first_message_id: u32,
    ) -> Self {
        Self {
            slot_id,
            sender_id,
            outbox: PacedQueue::new(link_floor_bps),
            reassembler: Reassembler::default(),
            cookie: None,
            next_message_id: first_message_id,
            pending: None,
            retry_at: None,
            retry_every: RETRY_BASE,
            policy,
            timer_resends: 0,
        }
    }

    fn outgoing(&mut self, kind: u8, peer_id: u16, message: Vec<u8>) -> Outgoing {
        let message_id = self.next_message_id;
        self.next_message_id = self.next_message_id.wrapping_add(1);
        Outgoing {
            route: Route {
                slot_id: self.slot_id,
                sender_id: peer_id,
                kind,
            },
            message_id,
            message,
        }
    }

    fn push(&mut self, outgoing: &Outgoing, now: Instant) {
        let datagrams = split_message(
            outgoing.route,
            outgoing.message_id,
            self.cookie,
            &outgoing.message,
        )
        .expect("Protocol v3 messages fit in sixteen chunks");
        for datagram in datagrams {
            self.outbox.push(relay_addr(), datagram, now);
        }
    }

    fn push_flight(&mut self, flight: &[Outgoing], now: Instant) {
        for outgoing in flight {
            self.push(outgoing, now);
        }
    }

    fn send_pending(&mut self, now: Instant) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        match &pending {
            Pending::CookieRequest => {
                let request = CookieFrame::Request {
                    slot_id: self.slot_id,
                    sender_id: self.sender_id,
                };
                self.outbox.push(relay_addr(), request.encode(), now);
            }
            Pending::Message(outgoing) => self.push(outgoing, now),
            Pending::Flight(flight) => self.push_flight(flight, now),
        }
        self.pending = Some(pending);
    }

    fn begin(&mut self, pending: Pending, reply_len: usize, now: Instant) {
        let request_len = match &pending {
            Pending::CookieRequest => COOKIE_FRAME_LEN,
            Pending::Message(outgoing) => outgoing.message.len(),
            Pending::Flight(flight) => flight.iter().map(|outgoing| outgoing.message.len()).sum(),
        };
        self.retry_every = match self.policy {
            RetryPolicy::SizeAware => retry_after(
                RETRY_BASE,
                request_len,
                reply_len,
                self.outbox.link_floor_bps(),
            ),
            RetryPolicy::Fixed => RETRY_BASE,
        };
        self.pending = Some(pending);
        self.send_pending(now);
        self.retry_at = Some(now + self.retry_every);
    }

    fn settle(&mut self) {
        self.pending = None;
        self.retry_at = None;
    }

    fn tick(&mut self, now: Instant) {
        if self.retry_at.is_some_and(|at| now >= at) {
            self.timer_resends += 1;
            self.send_pending(now);
            self.retry_at = Some(now + self.retry_every);
        }
    }

    fn accept_challenge(&mut self, datagram: &[u8]) -> bool {
        match CookieFrame::decode(datagram) {
            Ok(CookieFrame::Challenge {
                slot_id,
                sender_id,
                cookie,
            }) if slot_id == self.slot_id && sender_id == self.sender_id => {
                self.cookie = Some(cookie);
                true
            }
            _ => false,
        }
    }

    fn receive(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Option<(Route, Vec<u8>)> {
        if source != relay_addr() {
            return None;
        }
        let chunk = Chunk::decode(datagram).ok()?;
        let route = chunk.route;
        if route.slot_id != self.slot_id {
            return None;
        }
        self.reassembler
            .accept(source, chunk, now)
            .map(|message| (route, message))
    }
}

fn is_challenge(datagram: &[u8]) -> bool {
    datagram.len() == COOKIE_FRAME_LEN && datagram[4] == COOKIE_CHALLENGE_TYPE
}

fn v3_payload<'a>(
    message: &'a [u8],
    kind: u8,
    slot_id: &[u8; 8],
    sender_id: u16,
    target: u16,
) -> Option<&'a [u8]> {
    let frame = core_net::hushv3::decode(message)?;
    (frame.frame_type == kind
        && frame.slot_id == *slot_id
        && frame.room_id == ROOM_ID
        && frame.sender_id == sender_id
        && frame.target_sender_id == target)
        .then_some(frame.payload)
}

#[derive(Debug, PartialEq, Eq)]
struct Agreement {
    pake_key: [u8; 32],
    key_package_bytes: usize,
    commit_bytes: usize,
    welcome_bytes: usize,
}

impl Agreement {
    fn new(key: &SessionKey) -> Self {
        Self {
            pake_key: *key.as_bytes(),
            key_package_bytes: KEY_PACKAGE_FRAME_LEN,
            commit_bytes: COMMIT_FRAME_LEN,
            welcome_bytes: WELCOME_FRAME_LEN,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum JoinerPhase {
    Idle,
    AwaitCookie,
    AwaitPakeResp,
    AwaitGroup,
    Done,
    Failed,
}

struct Joiner {
    io: Endpoint,
    pin: PinCode,
    phase: JoinerPhase,
    starts_at: Instant,
    cookie_at: Option<Instant>,
    finished_at: Option<Instant>,
    initiator: Option<CpaceOquakeOffer>,
    pake_init: Vec<u8>,
    pake_key: Option<SessionKey>,
    commit_seen: bool,
    welcome_seen: bool,
    agreement: Option<Agreement>,
}

impl Joiner {
    fn new(pin: &PinCode, scenario: &Scenario, starts_at: Instant) -> Self {
        let slot_id = compute_slot_id(pin);
        let (initiator, pake_init) = cpace_oquake_offer(
            pin.as_str().as_bytes(),
            &public_context(&slot_id),
            b"",
            &mut OsEntropy,
        )
        .expect("CPaceOQUAKE initiation");
        Self {
            pin: PinCode::parse(pin.as_str()).expect("own PIN parses"),
            io: Endpoint::new(
                slot_id,
                JOINER_ID,
                scenario.link_floor_bps,
                scenario.policy,
                0x4a00_0000,
            ),
            phase: JoinerPhase::Idle,
            starts_at,
            cookie_at: None,
            finished_at: None,
            initiator: Some(initiator),
            pake_init,
            pake_key: None,
            commit_seen: false,
            welcome_seen: false,
            agreement: None,
        }
    }

    fn finished(&self) -> bool {
        matches!(self.phase, JoinerPhase::Done | JoinerPhase::Failed)
    }

    fn fail(&mut self) {
        self.io.settle();
        self.phase = JoinerPhase::Failed;
    }

    fn tick(&mut self, now: Instant) {
        match self.phase {
            JoinerPhase::Idle if now >= self.starts_at => {
                self.phase = JoinerPhase::AwaitCookie;
                self.io.begin(Pending::CookieRequest, COOKIE_FRAME_LEN, now);
            }
            JoinerPhase::AwaitCookie | JoinerPhase::AwaitPakeResp | JoinerPhase::AwaitGroup => {
                self.io.tick(now)
            }
            _ => {}
        }
    }

    fn on_datagram(&mut self, source: SocketAddr, datagram: &[u8], now: Instant) {
        if source != relay_addr() || self.finished() {
            return;
        }
        if is_challenge(datagram) {
            if self.io.accept_challenge(datagram) && self.phase == JoinerPhase::AwaitCookie {
                self.cookie_at = Some(now);
                let signal = v3_control(
                    HUSH_FRAME_PAKE_OFFER,
                    self.io.slot_id,
                    JOINER_ID,
                    HOST_ID,
                    self.pake_init.clone(),
                );
                let init = self
                    .io
                    .outgoing(HUSH_FRAME_PAKE_OFFER, JOINER_ID, signal.encode());
                self.io
                    .begin(Pending::Message(init), PAKE_RESP_FRAME_LEN, now);
                self.phase = JoinerPhase::AwaitPakeResp;
            }
            return;
        }
        let Some((route, message)) = self.io.receive(source, datagram, now) else {
            return;
        };
        if route.sender_id != JOINER_ID {
            return;
        }
        match (self.phase, route.kind) {
            (JoinerPhase::AwaitPakeResp, HUSH_FRAME_PAKE_ANSWER) => {
                self.on_pake_resp(&message, now)
            }
            (JoinerPhase::AwaitGroup, HUSH_FRAME_COMMIT | HUSH_FRAME_WELCOME) => {
                self.on_group_frame(route.kind, &message, now)
            }
            _ => {}
        }
    }

    fn on_pake_resp(&mut self, message: &[u8], now: Instant) {
        let Some(payload) = v3_payload(
            message,
            HUSH_FRAME_PAKE_ANSWER,
            &self.io.slot_id,
            HOST_ID,
            JOINER_ID,
        ) else {
            return;
        };
        let Some(initiator) = self.initiator.take() else {
            return;
        };
        let Ok((key, pake_fin, _)) = cpace_oquake_seal(
            &DST_CPACEOQUAKE_P384_1024,
            self.pin.as_str().as_bytes(),
            &public_context(&self.io.slot_id),
            &initiator,
            payload,
            &mut OsEntropy,
        ) else {
            self.fail();
            return;
        };
        let key = SessionKey::from_bytes(*key.as_bytes());
        let fin = v3_control(
            HUSH_FRAME_PAKE_SEAL,
            self.io.slot_id,
            JOINER_ID,
            HOST_ID,
            pake_fin,
        )
        .encode();
        let Ok(sealed_kp) =
            seal_pake_payload(&key, &self.io.slot_id, JOINER_ID, 1, mls_key_package())
        else {
            self.fail();
            return;
        };
        let key_package = v3_control(
            HUSH_FRAME_KEY_PACKAGE,
            self.io.slot_id,
            JOINER_ID,
            HOST_ID,
            sealed_kp,
        )
        .encode();
        let fin = self.io.outgoing(HUSH_FRAME_PAKE_SEAL, JOINER_ID, fin);
        let key_package = self
            .io
            .outgoing(HUSH_FRAME_KEY_PACKAGE, JOINER_ID, key_package);
        self.pake_key = Some(key);
        self.io.begin(
            Pending::Flight(vec![fin, key_package]),
            GROUP_REPLY_LEN,
            now,
        );
        self.phase = JoinerPhase::AwaitGroup;
    }

    fn on_group_frame(&mut self, kind: u8, message: &[u8], now: Instant) {
        match kind {
            HUSH_FRAME_COMMIT => {
                let Some(payload) = v3_payload(message, kind, &self.io.slot_id, HOST_ID, JOINER_ID)
                else {
                    return;
                };
                if payload != mls_commit() {
                    return;
                }
                self.commit_seen = true;
            }
            HUSH_FRAME_WELCOME => {
                let Some(payload) = v3_payload(message, kind, &self.io.slot_id, HOST_ID, JOINER_ID)
                else {
                    return;
                };
                let Some(key) = &self.pake_key else {
                    return;
                };
                let Ok(welcome) = open_pake_payload(key, &self.io.slot_id, HOST_ID, 2, payload)
                else {
                    self.fail();
                    return;
                };
                if welcome.as_slice() != mls_welcome() {
                    return;
                }
                self.welcome_seen = true;
            }
            _ => return,
        }
        if self.welcome_seen {
            self.agreement = self.pake_key.as_ref().map(Agreement::new);
            self.io.settle();
            self.phase = JoinerPhase::Done;
            self.finished_at = Some(now);
        }
    }
}

struct HostSession {
    pake_init: Vec<u8>,
    responder: Option<CpaceOquakeAnswer>,
    response: Outgoing,
    pake_key: Option<SessionKey>,
    group_flight: Option<Vec<Outgoing>>,
    group_retry_at: Option<Instant>,
}

struct Host {
    io: Endpoint,
    registered: bool,
    pin: PinCode,
    session: Option<HostSession>,
    joins_from: HashMap<u16, u32>,
    answer_resends: u32,
    agreement: Option<Agreement>,
    failed: bool,
}

impl Host {
    fn new(pin: PinCode, scenario: &Scenario) -> Self {
        Self {
            io: Endpoint::new(
                compute_slot_id(&pin),
                HOST_ID,
                scenario.link_floor_bps,
                scenario.policy,
                0x4800_0000,
            ),
            registered: false,
            pin,
            session: None,
            joins_from: HashMap::new(),
            answer_resends: 0,
            agreement: None,
            failed: false,
        }
    }

    fn start(&mut self, now: Instant) {
        self.io.begin(Pending::CookieRequest, COOKIE_FRAME_LEN, now);
    }

    fn tick(&mut self, now: Instant) {
        self.io.tick(now);
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if !session.group_retry_at.is_some_and(|at| now >= at) {
            return;
        }
        let Some(flight) = session.group_flight.as_ref() else {
            return;
        };
        self.io.push_flight(flight, now);
        self.answer_resends += 1;
        let every = retry_after(
            RETRY_BASE,
            GROUP_REPLY_LEN,
            GROUP_REPLY_LEN,
            self.io.outbox.link_floor_bps(),
        );
        session.group_retry_at = Some(now + every);
    }

    fn on_datagram(&mut self, source: SocketAddr, datagram: &[u8], now: Instant) {
        if source != relay_addr() {
            return;
        }
        if is_challenge(datagram) {
            if self.io.accept_challenge(datagram) && !self.registered {
                self.registered = true;
                let register = ControlSignal::RegisterSlot {
                    slot_id: self.io.slot_id,
                    room_id: ROOM_ID,
                    sender_id: HOST_ID,
                    version: PROTOCOL_VERSION,
                }
                .encode();
                let register = self.io.outgoing(KIND_REGISTER, HOST_ID, register);
                self.io
                    .begin(Pending::Message(register), PAKE_INIT_FRAME_LEN, now);
            }
            return;
        }
        let Some((route, message)) = self.io.receive(source, datagram, now) else {
            return;
        };
        match route.kind {
            HUSH_FRAME_PAKE_OFFER => self.on_pake_init(route.sender_id, &message, now),
            HUSH_FRAME_PAKE_SEAL => self.on_pake_fin(route.sender_id, &message),
            HUSH_FRAME_KEY_PACKAGE => self.on_key_package(route.sender_id, &message, now),
            _ => {}
        }
    }

    fn on_pake_init(&mut self, sender_id: u16, message: &[u8], now: Instant) {
        let Some(payload) = v3_payload(
            message,
            HUSH_FRAME_PAKE_OFFER,
            &self.io.slot_id,
            sender_id,
            HOST_ID,
        ) else {
            return;
        };
        *self.joins_from.entry(sender_id).or_default() += 1;
        if sender_id != JOINER_ID {
            return;
        }
        if let Some(session) = &self.session {
            if session.pake_init == payload {
                self.io.push(&session.response, now);
                self.answer_resends += 1;
            }
            return;
        }
        self.io.settle();
        let Ok((responder, response)) = cpace_oquake_answer(
            &DST_CPACEOQUAKE_P384_1024,
            self.pin.as_str().as_bytes(),
            &public_context(&self.io.slot_id),
            b"",
            payload,
            &mut OsEntropy,
        ) else {
            self.failed = true;
            return;
        };
        let response = v3_control(
            HUSH_FRAME_PAKE_ANSWER,
            self.io.slot_id,
            HOST_ID,
            JOINER_ID,
            response,
        )
        .encode();
        let response = self
            .io
            .outgoing(HUSH_FRAME_PAKE_ANSWER, sender_id, response);
        self.io.push(&response, now);
        self.session = Some(HostSession {
            pake_init: payload.to_vec(),
            responder: Some(responder),
            response,
            pake_key: None,
            group_flight: None,
            group_retry_at: None,
        });
    }

    fn on_pake_fin(&mut self, sender_id: u16, message: &[u8]) {
        let Some(payload) = v3_payload(
            message,
            HUSH_FRAME_PAKE_SEAL,
            &self.io.slot_id,
            sender_id,
            HOST_ID,
        ) else {
            return;
        };
        if sender_id != JOINER_ID {
            return;
        }
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if session.pake_key.is_some() {
            return;
        }
        let Some(responder) = session.responder.take() else {
            return;
        };
        let Ok((key, _)) = cpace_oquake_confirm(
            &DST_CPACEOQUAKE_P384_1024,
            &responder,
            payload,
            &mut OsEntropy,
        ) else {
            self.failed = true;
            return;
        };
        session.pake_key = Some(SessionKey::from_bytes(*key.as_bytes()));
    }

    fn on_key_package(&mut self, sender_id: u16, message: &[u8], now: Instant) {
        let Some(payload) = v3_payload(
            message,
            HUSH_FRAME_KEY_PACKAGE,
            &self.io.slot_id,
            sender_id,
            HOST_ID,
        ) else {
            return;
        };
        if sender_id != JOINER_ID {
            return;
        }
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if let Some(flight) = session.group_flight.as_ref() {
            self.io.push_flight(flight, now);
            self.answer_resends += 1;
            return;
        }
        let Some(key) = session.pake_key.clone() else {
            return;
        };
        let Ok(key_package) = open_pake_payload(&key, &self.io.slot_id, JOINER_ID, 1, payload)
        else {
            self.failed = true;
            return;
        };
        if key_package.as_slice() != mls_key_package() {
            self.failed = true;
            return;
        }
        let commit = v3_control(
            HUSH_FRAME_COMMIT,
            self.io.slot_id,
            HOST_ID,
            JOINER_ID,
            mls_commit().to_vec(),
        )
        .encode();
        let Ok(sealed_welcome) =
            seal_pake_payload(&key, &self.io.slot_id, HOST_ID, 2, mls_welcome())
        else {
            self.failed = true;
            return;
        };
        let welcome = v3_control(
            HUSH_FRAME_WELCOME,
            self.io.slot_id,
            HOST_ID,
            JOINER_ID,
            sealed_welcome,
        )
        .encode();
        let commit = self.io.outgoing(HUSH_FRAME_COMMIT, JOINER_ID, commit);
        let welcome = self.io.outgoing(HUSH_FRAME_WELCOME, JOINER_ID, welcome);
        let flight = vec![commit, welcome];
        self.io.push_flight(&flight, now);
        session.group_flight = Some(flight);
        session.group_retry_at = Some(
            now + retry_after(
                RETRY_BASE,
                GROUP_REPLY_LEN,
                GROUP_REPLY_LEN,
                self.io.outbox.link_floor_bps(),
            ),
        );
        self.agreement = Some(Agreement::new(&key));
    }
}

struct Relay {
    gate: AddressGate,
    hosts: HashMap<[u8; 8], SocketAddr>,
    joiners: HashMap<([u8; 8], u16), SocketAddr>,
    proven: HashSet<SocketAddr>,
    received: HashMap<SocketAddr, u64>,
    sent_unproven: HashMap<SocketAddr, u64>,
    forwarded_from: HashMap<SocketAddr, u64>,
}

impl Relay {
    fn new(now: Instant) -> Self {
        Self {
            gate: AddressGate::new(CookieJar::new(now).expect("operating system entropy")),
            hosts: HashMap::new(),
            joiners: HashMap::new(),
            proven: HashSet::new(),
            received: HashMap::new(),
            sent_unproven: HashMap::new(),
            forwarded_from: HashMap::new(),
        }
    }

    fn on_datagram(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        *self.received.entry(source).or_default() += datagram.len() as u64;
        let mut out = Vec::new();
        if datagram.len() > 4 && datagram[..4] == CONTROL_MAGIC {
            match datagram[4] {
                COOKIE_REQUEST_TYPE => {
                    if let GateDecision::Reply(reply) =
                        self.gate.on_cookie_request(source, datagram, now)
                    {
                        out.push((source, reply));
                    }
                }
                CHUNK_FRAME_TYPE => {
                    if let Ok(chunk) = Chunk::decode(datagram) {
                        match self.gate.on_chunk(source, &chunk, datagram.len(), now) {
                            GateDecision::Forward => {
                                self.proven.insert(source);
                                if let Some(destination) = self.route(source, &chunk) {
                                    *self.forwarded_from.entry(source).or_default() += 1;
                                    let mut stripped = chunk;
                                    stripped.cookie = None;
                                    out.push((destination, stripped.encode()));
                                }
                            }
                            GateDecision::Reply(reply) => out.push((source, reply)),
                            GateDecision::Drop => {}
                        }
                    }
                }
                _ => {}
            }
        }
        for (destination, reply) in &out {
            if !self.proven.contains(destination) {
                *self.sent_unproven.entry(*destination).or_default() += reply.len() as u64;
            }
        }
        out
    }

    fn route(&mut self, source: SocketAddr, chunk: &Chunk) -> Option<SocketAddr> {
        let slot_id = chunk.route.slot_id;
        let peer = (slot_id, chunk.route.sender_id);
        match chunk.route.kind {
            KIND_REGISTER => {
                self.hosts.entry(slot_id).or_insert(source);
                None
            }
            HUSH_FRAME_PAKE_OFFER => {
                let host = *self.hosts.get(&slot_id)?;
                if host == source {
                    return None;
                }
                self.joiners.insert(peer, source);
                Some(host)
            }
            HUSH_FRAME_PAKE_SEAL | HUSH_FRAME_KEY_PACKAGE
                if self.joiners.get(&peer) == Some(&source) =>
            {
                self.hosts.get(&slot_id).copied()
            }
            HUSH_FRAME_PAKE_ANSWER | HUSH_FRAME_COMMIT | HUSH_FRAME_WELCOME
                if self.hosts.get(&slot_id) == Some(&source) =>
            {
                self.joiners.get(&peer).copied()
            }
            _ => None,
        }
    }

    fn never_sent_more_than_received_before_proof(&self) -> Result<(), String> {
        for (address, sent) in &self.sent_unproven {
            let received = self.received.get(address).copied().unwrap_or(0);
            if *sent > received {
                return Err(format!(
                    "{address}: sent {sent} bytes before proof, received {received}"
                ));
            }
        }
        Ok(())
    }
}

struct Attack {
    prng: Prng,
    every: Duration,
    next_at: Instant,
    round: u64,
    own_cookie: Option<[u8; COOKIE_LEN]>,
    datagrams: u64,
    bytes: u64,
}

impl Attack {
    fn new(seed: u64, every: Duration, starts_at: Instant) -> Self {
        Self {
            prng: Prng(seed ^ 0xa77a_c4e5),
            every,
            next_at: starts_at,
            round: 0,
            own_cookie: None,
            datagrams: 0,
            bytes: 0,
        }
    }

    fn chunks(
        &mut self,
        slot_id: [u8; 8],
        kind: u8,
        sender_id: u16,
        cookie: Option<[u8; COOKIE_LEN]>,
        payload_len: usize,
    ) -> Vec<Vec<u8>> {
        let route = Route {
            slot_id,
            sender_id,
            kind,
        };
        let target = if kind == HUSH_FRAME_PAKE_OFFER {
            HOST_ID
        } else {
            JOINER_ID
        };
        let message = v3_control(
            kind,
            slot_id,
            sender_id,
            target,
            self.prng.bytes(payload_len),
        )
        .encode();
        split_message(route, self.prng.next() as u32, cookie, &message).expect("fits")
    }

    fn round(&mut self, slot_id: [u8; 8], now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        if now < self.next_at {
            return Vec::new();
        }
        self.next_at = now + self.every;
        let victim = victim_addr();
        let mut out = Vec::new();
        if self.own_cookie.is_none() {
            let request = CookieFrame::Request {
                slot_id,
                sender_id: ATTACKER_ID,
            };
            out.push((attacker_addr(), request.encode()));
        }
        let own_cookie = self.own_cookie;
        match self.round % 8 {
            0 => {
                let request = CookieFrame::Request {
                    slot_id,
                    sender_id: self.prng.next() as u16,
                };
                out.push((victim, request.encode()));
            }
            1 => out.extend(
                self.chunks(
                    slot_id,
                    HUSH_FRAME_PAKE_OFFER,
                    JOINER_ID,
                    None,
                    PAKE_INIT_PAYLOAD_LEN,
                )
                .into_iter()
                .map(|datagram| (victim, datagram)),
            ),
            2 => out.extend(
                self.chunks(
                    slot_id,
                    HUSH_FRAME_PAKE_OFFER,
                    ATTACKER_ID,
                    own_cookie,
                    PAKE_INIT_PAYLOAD_LEN,
                )
                .into_iter()
                .map(|datagram| (victim, datagram)),
            ),
            3 => {
                let cookie = Some(self.prng.cookie());
                out.extend(
                    self.chunks(
                        slot_id,
                        HUSH_FRAME_PAKE_OFFER,
                        JOINER_ID,
                        cookie,
                        PAKE_INIT_PAYLOAD_LEN,
                    )
                    .into_iter()
                    .map(|datagram| (victim, datagram)),
                );
            }
            4 => {
                let register = ControlSignal::RegisterSlot {
                    slot_id,
                    room_id: ROOM_ID,
                    sender_id: ATTACKER_ID,
                    version: PROTOCOL_VERSION,
                }
                .encode();
                let route = Route {
                    slot_id,
                    sender_id: ATTACKER_ID,
                    kind: KIND_REGISTER,
                };
                for datagram in split_message(route, 7, own_cookie, &register).expect("fits") {
                    out.push((victim, datagram));
                }
            }
            5 => {
                let cookie = Some(self.prng.cookie());
                out.extend(
                    self.chunks(
                        slot_id,
                        HUSH_FRAME_PAKE_ANSWER,
                        JOINER_ID,
                        cookie,
                        PAKE_RESP_PAYLOAD_LEN,
                    )
                    .into_iter()
                    .map(|datagram| (host_addr(), datagram)),
                );
            }
            6 => {
                let cookie = Some(self.prng.cookie());
                out.extend(
                    self.chunks(
                        slot_id,
                        HUSH_FRAME_PAKE_SEAL,
                        JOINER_ID,
                        cookie,
                        PAKE_FIN_PAYLOAD_LEN,
                    )
                    .into_iter()
                    .map(|datagram| (joiner_addr(), datagram)),
                );
            }
            _ => {
                out.push((victim, self.prng.bytes(10)));
                let route = Route {
                    slot_id,
                    sender_id: JOINER_ID,
                    kind: HUSH_FRAME_PAKE_OFFER,
                };
                let mut tiny = split_message(route, 13, None, &[0x42])
                    .expect("fits")
                    .remove(0);
                tiny.truncate(CHUNK_HEADER_BYTES + 1);
                out.push((victim, tiny));
            }
        }
        self.round += 1;
        for (_, datagram) in &out {
            self.datagrams += 1;
            self.bytes += datagram.len() as u64;
        }
        out
    }

    fn observe(&mut self, outputs: &[(SocketAddr, Vec<u8>)]) {
        for (destination, datagram) in outputs {
            if *destination == attacker_addr()
                && let Ok(CookieFrame::Challenge { cookie, .. }) = CookieFrame::decode(datagram)
            {
                self.own_cookie = Some(cookie);
            }
        }
    }
}

struct Links {
    joiner_up: NetworkImpairment,
    joiner_down: NetworkImpairment,
    host_up: NetworkImpairment,
    host_down: NetworkImpairment,
}

impl Links {
    fn new(profile: NetProfile, seed: u64) -> Self {
        let mut prng = Prng(seed.wrapping_mul(0x0100_0000_01b3) ^ profile.bitrate_bps() as u64);
        Self {
            joiner_up: NetworkImpairment::new(profile, prng.next()),
            joiner_down: NetworkImpairment::new(profile, prng.next()),
            host_up: NetworkImpairment::new(profile, prng.next()),
            host_down: NetworkImpairment::new(profile, prng.next()),
        }
    }

    fn all(&self) -> [&NetworkImpairment; 4] {
        [
            &self.joiner_up,
            &self.joiner_down,
            &self.host_up,
            &self.host_down,
        ]
    }

    fn dispatch(
        &mut self,
        outputs: Vec<(SocketAddr, Vec<u8>)>,
        elsewhere: &mut Vec<(SocketAddr, Vec<u8>)>,
        now: Instant,
    ) {
        for (destination, datagram) in outputs {
            if destination == joiner_addr() {
                self.joiner_down.enqueue(datagram, destination, now);
            } else if destination == host_addr() {
                self.host_down.enqueue(datagram, destination, now);
            } else {
                elsewhere.push((destination, datagram));
            }
        }
    }
}

struct Scenario {
    profile: NetProfile,
    seed: u64,
    link_floor_bps: u32,
    policy: RetryPolicy,
    attack_every: Option<Duration>,
}

impl Scenario {
    fn paced(profile: NetProfile, seed: u64) -> Self {
        Self {
            profile,
            seed,
            link_floor_bps: SLOWEST_LINK_BPS,
            policy: RetryPolicy::SizeAware,
            attack_every: None,
        }
    }
}

struct Outcome {
    slot_id: [u8; 8],
    commit_seen: bool,
    cookie_after: Option<Duration>,
    completed_after: Option<Duration>,
    joiner_failed: bool,
    host_failed: bool,
    joiner_agreement: Option<Agreement>,
    host_agreement: Option<Agreement>,
    joiner_resends: u32,
    host_answer_resends: u32,
    wire_bytes: u64,
    queue_drops: u64,
    loss_drops: u64,
    host_uplink_queue_drops: u64,
    host_joins_from: HashMap<u16, u32>,
    relay: Relay,
    elsewhere: Vec<(SocketAddr, Vec<u8>)>,
    attack_datagrams: u64,
    attack_bytes: u64,
}

fn run(scenario: &Scenario) -> Outcome {
    let t0 = Instant::now();
    let pin = PinCode::generate().expect("operating system entropy");
    let slot_id = compute_slot_id(&pin);
    let mut relay = Relay::new(t0);
    let mut host = Host::new(
        PinCode::parse(pin.as_str()).expect("own PIN parses"),
        scenario,
    );
    let mut joiner = Joiner::new(&pin, scenario, t0 + JOINER_STARTS);
    let mut links = Links::new(scenario.profile, scenario.seed);
    let mut attack = scenario
        .attack_every
        .map(|every| Attack::new(scenario.seed, every, t0));
    let mut elsewhere = Vec::new();
    let deadline = t0 + JOINER_STARTS + GIVE_UP;
    let mut now = t0;
    host.start(now);
    while now <= deadline && !joiner.finished() {
        host.tick(now);
        joiner.tick(now);
        for (destination, datagram) in host.io.outbox.pop_due(now) {
            links.host_up.enqueue(datagram, destination, now);
        }
        for (destination, datagram) in joiner.io.outbox.pop_due(now) {
            links.joiner_up.enqueue(datagram, destination, now);
        }
        if let Some(attack) = attack.as_mut() {
            for (source, datagram) in attack.round(slot_id, now) {
                let outputs = relay.on_datagram(source, &datagram, now);
                attack.observe(&outputs);
                links.dispatch(outputs, &mut elsewhere, now);
            }
        }
        for (_, datagram) in links.joiner_up.pop_ready(now) {
            let outputs = relay.on_datagram(joiner_addr(), &datagram, now);
            links.dispatch(outputs, &mut elsewhere, now);
        }
        for (_, datagram) in links.host_up.pop_ready(now) {
            let outputs = relay.on_datagram(host_addr(), &datagram, now);
            links.dispatch(outputs, &mut elsewhere, now);
        }
        for (_, datagram) in links.joiner_down.pop_ready(now) {
            joiner.on_datagram(relay_addr(), &datagram, now);
        }
        for (_, datagram) in links.host_down.pop_ready(now) {
            host.on_datagram(relay_addr(), &datagram, now);
        }
        now += STEP;
    }
    let completed_after = joiner
        .finished_at
        .filter(|_| joiner.phase == JoinerPhase::Done)
        .map(|at| at - joiner.starts_at);
    Outcome {
        slot_id,
        commit_seen: joiner.commit_seen,
        cookie_after: joiner.cookie_at.map(|at| at - joiner.starts_at),
        completed_after,
        joiner_failed: joiner.phase == JoinerPhase::Failed,
        host_failed: host.failed,
        joiner_agreement: joiner.agreement.take(),
        host_agreement: host.agreement.take(),
        joiner_resends: joiner.io.timer_resends,
        host_answer_resends: host.answer_resends,
        wire_bytes: links
            .all()
            .iter()
            .map(|link| link.wire_bytes_transmitted)
            .sum(),
        queue_drops: links
            .all()
            .iter()
            .map(|link| link.packets_dropped_queue)
            .sum(),
        loss_drops: links
            .all()
            .iter()
            .map(|link| link.packets_dropped_loss)
            .sum(),
        host_uplink_queue_drops: links.host_up.packets_dropped_queue,
        host_joins_from: host.joins_from.clone(),
        relay,
        elsewhere,
        attack_datagrams: attack.as_ref().map_or(0, |attack| attack.datagrams),
        attack_bytes: attack.as_ref().map_or(0, |attack| attack.bytes),
    }
}

fn assert_agreed(outcome: &Outcome, label: &str) {
    assert!(!outcome.joiner_failed, "{label}: joiner handshake failed");
    assert!(!outcome.host_failed, "{label}: host handshake failed");
    let joiner = outcome
        .joiner_agreement
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: joiner finished without a key"));
    let host = outcome
        .host_agreement
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: host finished without a key"));
    assert_eq!(
        joiner, host,
        "{label}: both sides hold the same CPaceOQUAKE key"
    );
    assert_ne!(joiner.pake_key, [0u8; 32], "{label}");
    assert_eq!(joiner.key_package_bytes, KEY_PACKAGE_FRAME_LEN, "{label}");
    assert_eq!(joiner.commit_bytes, COMMIT_FRAME_LEN, "{label}");
    assert_eq!(joiner.welcome_bytes, WELCOME_FRAME_LEN, "{label}");
}

fn assert_relay_is_safe(outcome: &Outcome, label: &str) {
    if let Err(why) = outcome.relay.never_sent_more_than_received_before_proof() {
        panic!("{label}: {why}");
    }
    for source in outcome.relay.forwarded_from.keys() {
        assert!(
            *source == host_addr() || *source == joiner_addr(),
            "{label}: relay forwarded traffic from {source}"
        );
    }
    assert_eq!(
        outcome.relay.hosts.get(&outcome.slot_id),
        Some(&host_addr()),
        "{label}"
    );
    assert_eq!(
        outcome.relay.joiners.get(&(outcome.slot_id, JOINER_ID)),
        Some(&joiner_addr()),
        "{label}"
    );
    assert!(
        outcome
            .host_joins_from
            .keys()
            .all(|sender| *sender == JOINER_ID),
        "{label}: host saw PAKE init from {:?}",
        outcome.host_joins_from
    );
}

fn seconds(duration: Duration) -> String {
    format!("{:.1} s", duration.as_secs_f64())
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values
        .get(values.len() / 2)
        .copied()
        .unwrap_or(Duration::ZERO)
}

struct Summary {
    completed: usize,
    median: Duration,
    worst: Duration,
    cookie_median: Duration,
    joiner_resends: u32,
    host_answer_resends: u32,
    wire_bytes: u64,
    queue_drops: u64,
    loss_drops: u64,
}

impl Summary {
    fn of(outcomes: &[Outcome]) -> Self {
        let times: Vec<Duration> = outcomes.iter().filter_map(|o| o.completed_after).collect();
        Self {
            completed: times.len(),
            worst: times.iter().max().copied().unwrap_or(Duration::ZERO),
            median: median(times),
            cookie_median: median(outcomes.iter().filter_map(|o| o.cookie_after).collect()),
            joiner_resends: outcomes.iter().map(|o| o.joiner_resends).sum(),
            host_answer_resends: outcomes.iter().map(|o| o.host_answer_resends).sum(),
            wire_bytes: outcomes.iter().map(|o| o.wire_bytes).sum(),
            queue_drops: outcomes.iter().map(|o| o.queue_drops).sum(),
            loss_drops: outcomes.iter().map(|o| o.loss_drops).sum(),
        }
    }

    fn per_join(value: u64, outcomes: usize) -> f64 {
        value as f64 / outcomes.max(1) as f64
    }
}

fn real_pake_signals(slot_id: [u8; 8]) -> ([ControlSignal; 3], SessionKey) {
    let prs = b"123456";
    let context = public_context(&slot_id);
    let (initiator, init) = cpace_oquake_offer(prs, &context, b"", &mut OsEntropy).unwrap();
    let (responder, response) = cpace_oquake_answer(
        &DST_CPACEOQUAKE_P384_1024,
        prs,
        &context,
        b"",
        &init,
        &mut OsEntropy,
    )
    .unwrap();
    let (joiner_key, fin, _) = cpace_oquake_seal(
        &DST_CPACEOQUAKE_P384_1024,
        prs,
        &context,
        &initiator,
        &response,
        &mut OsEntropy,
    )
    .unwrap();
    let (host_key, _) =
        cpace_oquake_confirm(&DST_CPACEOQUAKE_P384_1024, &responder, &fin, &mut OsEntropy).unwrap();
    assert_eq!(joiner_key.as_bytes(), host_key.as_bytes());
    (
        [
            v3_control(HUSH_FRAME_PAKE_OFFER, slot_id, JOINER_ID, HOST_ID, init),
            v3_control(
                HUSH_FRAME_PAKE_ANSWER,
                slot_id,
                HOST_ID,
                JOINER_ID,
                response,
            ),
            v3_control(HUSH_FRAME_PAKE_SEAL, slot_id, JOINER_ID, HOST_ID, fin),
        ],
        SessionKey::from_bytes(*host_key.as_bytes()),
    )
}

fn assert_wire_message(
    signal: &ControlSignal,
    message_id: u32,
    frame_len: usize,
    expected: &[usize],
) {
    let encoded = signal.encode();
    assert_eq!(ControlSignal::decode(&encoded).unwrap(), *signal);
    assert_eq!(encoded.len(), frame_len);
    let route = Route {
        slot_id: [1; 8],
        sender_id: JOINER_ID,
        kind: encoded[4],
    };
    let datagrams = split_message(route, message_id, Some([0; COOKIE_LEN]), &encoded).unwrap();
    let sizes: Vec<usize> = datagrams.iter().map(Vec::len).collect();
    assert_eq!(sizes, expected);
    assert_eq!(datagrams.len(), frame_len.div_ceil(MAX_CHUNK_PAYLOAD));
    assert!(
        datagrams
            .iter()
            .all(|datagram| datagram.len() <= MAX_DATAGRAM_BYTES)
    );
    let source: SocketAddr = "192.0.2.1:5000".parse().unwrap();
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let mut completed = None;
    for (position, datagram) in datagrams.iter().rev().enumerate() {
        let result = reassembler.accept(source, Chunk::decode(datagram).unwrap(), now);
        if position + 1 == datagrams.len() {
            completed = result;
        } else {
            assert!(result.is_none());
        }
    }
    assert_eq!(completed.unwrap(), encoded);
    assert_eq!(reassembler.pending_count(), 0);
}

#[test]
fn proof_v3_pake_and_mls_messages_have_real_sizes_and_cross_multiple_mtu_safe_chunks() {
    let slot_id = [1; 8];
    let register = ControlSignal::RegisterSlot {
        slot_id,
        room_id: ROOM_ID,
        sender_id: HOST_ID,
        version: PROTOCOL_VERSION,
    }
    .encode();
    assert_eq!(register.len(), REGISTER_LEN);
    assert_eq!(mls_key_package().len(), MLS_KEY_PACKAGE_LEN);
    assert_eq!(mls_commit().len(), MLS_COMMIT_LEN);
    assert_eq!(mls_welcome().len(), MLS_WELCOME_LEN);
    let (pake, key) = real_pake_signals(slot_id);
    let sealed_kp = seal_pake_payload(&key, &slot_id, JOINER_ID, 1, mls_key_package()).unwrap();
    let sealed_welcome = seal_pake_payload(&key, &slot_id, HOST_ID, 2, mls_welcome()).unwrap();
    let key_package = v3_control(
        HUSH_FRAME_KEY_PACKAGE,
        slot_id,
        JOINER_ID,
        HOST_ID,
        sealed_kp,
    );
    let commit = v3_control(
        HUSH_FRAME_COMMIT,
        slot_id,
        HOST_ID,
        JOINER_ID,
        mls_commit().to_vec(),
    );
    let welcome = v3_control(
        HUSH_FRAME_WELCOME,
        slot_id,
        HOST_ID,
        JOINER_ID,
        sealed_welcome,
    );
    assert_wire_message(&pake[0], 1, PAKE_INIT_FRAME_LEN, &[166]);
    assert_wire_message(&pake[1], 2, PAKE_RESP_FRAME_LEN, &[934, 933]);
    assert_wire_message(&pake[2], 3, PAKE_FIN_FRAME_LEN, &[854, 854]);
    assert_wire_message(
        &key_package,
        4,
        KEY_PACKAGE_FRAME_LEN,
        &[974, 974, 974, 971],
    );
    assert_wire_message(&commit, 5, COMMIT_FRAME_LEN, &[1038, 1038, 1038, 1036]);
    assert_wire_message(
        &welcome,
        6,
        WELCOME_FRAME_LEN,
        &[1040, 1040, 1040, 1040, 1040, 1040],
    );
    println!(
        "[PROOF] Protocol v3 CPaceOQUAKE P-384: init {PAKE_INIT_PAYLOAD_LEN} B payload/{PAKE_INIT_FRAME_LEN} B frame/1 chunk; response {PAKE_RESP_PAYLOAD_LEN} B payload/{PAKE_RESP_FRAME_LEN} B frame/2 chunks; final {PAKE_FIN_PAYLOAD_LEN} B payload/{PAKE_FIN_FRAME_LEN} B frame/2 chunks"
    );
    println!(
        "[PROOF] real hybrid MLS: KeyPackage {MLS_KEY_PACKAGE_LEN} B + {PAKE_SEAL_LEN} B seal = {KEY_PACKAGE_FRAME_LEN} B frame/4 chunks; Commit {MLS_COMMIT_LEN} B = {COMMIT_FRAME_LEN} B frame/4 chunks; Welcome {MLS_WELCOME_LEN} B + {PAKE_SEAL_LEN} B seal = {WELCOME_FRAME_LEN} B frame/6 chunks; every datagram <= {MAX_DATAGRAM_BYTES} B"
    );
}

#[test]
fn proof_v3_handshake_completes_over_2g_and_3g_through_a_cookie_relay() {
    for profile in PROFILES {
        let outcomes: Vec<Outcome> = (1..=SEEDS)
            .map(|seed| run(&Scenario::paced(profile, seed)))
            .collect();
        for (seed, outcome) in (1..=SEEDS).zip(&outcomes) {
            let label = format!("{} seed {seed}", profile.label());
            assert!(
                outcome.completed_after.is_some(),
                "{label}: no agreement within {}",
                seconds(GIVE_UP)
            );
            assert_agreed(outcome, &label);
            assert_relay_is_safe(outcome, &label);
            assert!(outcome.elsewhere.is_empty(), "{label}");
        }
        let summary = Summary::of(&outcomes);
        let commits = outcomes
            .iter()
            .filter(|outcome| outcome.commit_seen)
            .count();
        assert!(commits > 0, "{}", profile.label());
        assert!(
            summary.worst <= Duration::from_secs(75),
            "{}: worst {} exceeds the budget",
            profile.label(),
            seconds(summary.worst)
        );
        assert!(
            summary.median <= Duration::from_secs(50),
            "{}: median {} exceeds the budget",
            profile.label(),
            seconds(summary.median)
        );
        println!(
            "[PROOF] {} ({} kbps, {} ms one way): {}/{SEEDS} Protocol v3 joins agreed on the CPaceOQUAKE key after real multi-chunk PAKE and MLS frames; median {}, worst {}; {commits}/{SEEDS} joins also received Commit; relay cookie after {} (median); {:.1} KB on air per join; per join the joiner resent {:.2} times and the host answered a repeat {:.2} times; datagrams lost to fading {}, to full queues {}",
            profile.label(),
            profile.bitrate_bps() / 1000,
            profile.one_way_delay_ms(),
            summary.completed,
            seconds(summary.median),
            seconds(summary.worst),
            seconds(summary.cookie_median),
            Summary::per_join(summary.wire_bytes, outcomes.len()) / 1000.0,
            Summary::per_join(u64::from(summary.joiner_resends), outcomes.len()),
            Summary::per_join(u64::from(summary.host_answer_resends), outcomes.len()),
            summary.loss_drops,
            summary.queue_drops,
        );
    }
}

#[test]
fn proof_unpaced_multi_chunk_v3_messages_never_complete_over_gprs() {
    let mut drops = 0u64;
    for seed in 1..=SEEDS {
        let scenario = Scenario {
            link_floor_bps: u32::MAX,
            ..Scenario::paced(NetProfile::Gprs2G, seed)
        };
        let outcome = run(&scenario);
        let label = format!("unpaced GPRS seed {seed}");
        assert!(outcome.completed_after.is_none(), "{label}: completed");
        assert!(outcome.host_uplink_queue_drops > 0, "{label}");
        assert!(
            outcome
                .host_joins_from
                .get(&JOINER_ID)
                .is_some_and(|count| *count > 0),
            "{label}"
        );
        assert!(outcome.joiner_agreement.is_none(), "{label}");
        assert_relay_is_safe(&outcome, &label);
        drops += outcome.host_uplink_queue_drops;
    }
    println!(
        "[PROOF] control: {} with multi-chunk v3 responses sent back to back: 0/{SEEDS} joins complete within {}; the host's link queue dropped response chunks {drops} times",
        NetProfile::Gprs2G.label(),
        seconds(GIVE_UP)
    );
}

#[test]
fn proof_size_aware_retry_saves_resending_v3_messages_on_gprs() {
    let mut fixed = Vec::new();
    let mut size_aware = Vec::new();
    for seed in 1..=SEEDS {
        fixed.push(run(&Scenario {
            policy: RetryPolicy::Fixed,
            ..Scenario::paced(NetProfile::Gprs2G, seed)
        }));
        size_aware.push(run(&Scenario::paced(NetProfile::Gprs2G, seed)));
    }
    for (seed, outcome) in (1..=SEEDS).zip(fixed.iter().chain(size_aware.iter())) {
        assert_agreed(outcome, &format!("GPRS seed {seed}"));
    }
    let fixed_summary = Summary::of(&fixed);
    let aware_summary = Summary::of(&size_aware);
    let resends = |summary: &Summary| summary.joiner_resends + summary.host_answer_resends;
    println!(
        "[PROOF] {} retry timer: a fixed {} timer resent {} times in {SEEDS} joins (median {}, {:.1} KB on air per join); the size-aware {} PAKE timer and {} group-flight timer resent {} times (median {}, {:.1} KB per join)",
        NetProfile::Gprs2G.label(),
        seconds(RETRY_BASE),
        resends(&fixed_summary),
        seconds(fixed_summary.median),
        Summary::per_join(fixed_summary.wire_bytes, fixed.len()) / 1000.0,
        seconds(retry_after(
            RETRY_BASE,
            PAKE_INIT_FRAME_LEN,
            PAKE_RESP_FRAME_LEN,
            SLOWEST_LINK_BPS
        )),
        seconds(retry_after(
            RETRY_BASE,
            GROUP_REQUEST_LEN,
            GROUP_REPLY_LEN,
            SLOWEST_LINK_BPS
        )),
        resends(&aware_summary),
        seconds(aware_summary.median),
        Summary::per_join(aware_summary.wire_bytes, size_aware.len()) / 1000.0,
    );
    assert!(resends(&aware_summary) < resends(&fixed_summary));
    assert!(aware_summary.wire_bytes < fixed_summary.wire_bytes);
}

#[test]
fn proof_spoofed_traffic_is_never_forwarded_or_amplified() {
    for profile in [NetProfile::Gprs2G, NetProfile::Weak3G] {
        for seed in 1..=4 {
            let scenario = Scenario {
                attack_every: Some(Duration::from_millis(150)),
                ..Scenario::paced(profile, seed)
            };
            let outcome = run(&scenario);
            let label = format!("{} under attack, seed {seed}", profile.label());
            assert!(outcome.completed_after.is_some(), "{label}: no agreement");
            assert_agreed(&outcome, &label);
            assert_relay_is_safe(&outcome, &label);
            assert!(outcome.attack_datagrams >= 40, "{label}");
            let victim = victim_addr();
            let to_victim: Vec<&Vec<u8>> = outcome
                .elsewhere
                .iter()
                .filter(|(destination, _)| *destination == victim)
                .map(|(_, datagram)| datagram)
                .collect();
            assert!(!to_victim.is_empty(), "{label}");
            for datagram in &to_victim {
                assert!(
                    matches!(
                        CookieFrame::decode(datagram),
                        Ok(CookieFrame::Challenge { .. })
                    ),
                    "{label}: the victim only ever gets challenges"
                );
            }
            let sent: u64 = to_victim.iter().map(|datagram| datagram.len() as u64).sum();
            let received = outcome.relay.received.get(&victim).copied().unwrap_or(0);
            assert!(sent <= received, "{label}: {sent} > {received}");
            assert!(
                outcome.elsewhere.iter().all(|(destination, _)| {
                    *destination == victim || *destination == attacker_addr()
                }),
                "{label}"
            );
            if seed == 1 {
                println!(
                    "[PROOF] {} under spoofing ({} forged datagrams, {:.1} KB): v3 join agreed after {}; relay forwarded none of them; the spoofed victim got {} B of cookie challenges for {} B sent in its name ({:.3}x)",
                    profile.label(),
                    outcome.attack_datagrams,
                    outcome.attack_bytes as f64 / 1000.0,
                    seconds(outcome.completed_after.unwrap_or_default()),
                    sent,
                    received,
                    sent as f64 / received.max(1) as f64,
                );
            }
        }
    }
}
