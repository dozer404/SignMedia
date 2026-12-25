// Checks files with c2pa-ts, which shares no code with the SDK that SignMedia uses.
// Prints one JSON object: file -> {intact, codes}. `intact` is null without credentials.
import 'reflect-metadata';
import { readFile } from 'node:fs/promises';
import { createAsset } from '@trustnxt/c2pa-ts/asset';
import { SuperBox } from '@trustnxt/c2pa-ts/jumbf';
import { ManifestStore, ValidationResult } from '@trustnxt/c2pa-ts/manifest';

async function check(path) {
    let result;
    try {
        const asset = await createAsset(await readFile(path));
        const jumbf = await asset.getManifestJUMBF();
        if (!jumbf) return { intact: null, codes: [] };
        result = await ManifestStore.read(SuperBox.fromBuffer(jumbf)).validate(asset);
    } catch (error) {
        result = ValidationResult.fromError(error);
        return { intact: false, codes: [String(error.message ?? error)] };
    }
    const codes = result.statusEntries.filter(entry => !entry.success).map(entry => entry.code);
    return { intact: result.isValid, codes };
}

const results = {};
for (const path of process.argv.slice(2)) results[path] = await check(path);
console.log(JSON.stringify(results));
