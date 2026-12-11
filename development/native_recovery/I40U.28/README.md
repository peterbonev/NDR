# U.28 — native HyperROOT evidence Root

Checkpoint NATIVE_NDR_ROOT_ATTACHMENT_HARNESS_PASS_GENERAL_FOREST_HOLD.

Development moved into HyperROOT branch dev/ndr-native-attachment, based on native Node store implementation 6b825079f79eb6656185587cdc62cef07a1735c8. Qualified component commit ea645f12777f862613e8782bc8f1835f25d1a07b.
https://github.com/peterbonev/hyperroot/tree/dev/ndr-native-attachment

The dedicated Root attaches ordinary native Nodes containing only 96-byte canonical NDR evidence locators. A durable native Node allocation is membership, without a second membership journal or settlement state machine. Native identity independent of source staging identity. Exact replay index, read and reopen verification callback. 77 checks each GCC/Clang/ASan+UBSan (231 aggregate) in a reconstructed local harness using byte-identical native Node store/backing/unattached files and reconstructed foundation subset; test-double source verifier. Full HyperROOT compile and direct U.27-to-native verification not qualified. See HyperROOT docs/NDR_NATIVE_ATTACHMENT_U28.md for reproduction and limitations.

NDR U.27 arenas remain evidence staging only, not the general HyperROOT identity namespace. Next U.29 must bind U.27 native slab verification and persistent source lookup directly to the new native attachment API, avoiding caller-supplied verification flags; durable provenance and independently managed native recovery count/identity owner remain gates. No main promotion. P2 denied.
