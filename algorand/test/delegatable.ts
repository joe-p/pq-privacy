// Deploying and calling puya-sol `--delegatable` apps on LocalNet.
//
// Mirrors puya-sol's own test harness (tests/solidity-semantic-tests/
// framework/deploy.py): every delegatable app is created by a fresh creator,
// publishes its runtime program in its "__cp_$delegate" box, and then has
// that creator rekeyed to the app, which makes the published code frozen and
// lets the app create delegate copies in the creator's name.

import fs from "node:fs";
import path from "node:path";
import algosdk from "algosdk";
import { Localnet } from "@algosdk/future";

type Account = Awaited<ReturnType<Localnet["generateAccount"]>>;

const PAGE_SIZE = 2048;
const MAX_ARG_CHUNK = 1900;
const EMPTY_BOX_REF = { appIndex: 0, name: new Uint8Array() };
const DELEGATE_BOX = new TextEncoder().encode("__cp_$delegate");

export type Arc56 = {
  name: string;
  methods: ConstructorParameters<typeof algosdk.ABIMethod>[0][];
  state: { schema: { global: { ints: number; bytes: number } } };
};

export type DelegatableApp = {
  name: string;
  appId: bigint;
  appAddress: algosdk.Address;
  arc56: Arc56;
};

export class DelegatableDeployer {
  readonly localnet: Localnet;
  readonly funder: Account;
  /** An approve-everything app whose calls carry empty box references. */
  private padAppId?: bigint;

  constructor(localnet: Localnet, funder: Account) {
    this.localnet = localnet;
    this.funder = funder;
  }

  method(app: DelegatableApp, name: string): algosdk.ABIMethod {
    const spec = app.arc56.methods.find((m) => m.name === name);
    if (!spec) throw new Error(`${app.name} has no method ${name}`);
    return new algosdk.ABIMethod(spec);
  }

  async compile(teal: string): Promise<Uint8Array> {
    const result = await this.localnet.algod.compile(teal).do();
    return new Uint8Array(Buffer.from(result.result, "base64"));
  }

  /** Compile `<dir>/<file>.teal` after substituting TMPL_ template values. */
  async program(
    dir: string,
    file: string,
    templates: Record<string, bigint> = {},
  ): Promise<Uint8Array> {
    let teal = fs.readFileSync(path.join(dir, `${file}.teal`), "utf8");
    if (!teal.includes("TMPL_")) {
      return new Uint8Array(fs.readFileSync(path.join(dir, `${file}.bin`)));
    }
    for (const [key, value] of Object.entries(templates)) {
      teal = teal.replaceAll(`TMPL_${key}`, value.toString());
    }
    const unresolved = teal.match(/TMPL_\w+/);
    if (unresolved) throw new Error(`${file}: no value for ${unresolved[0]}`);
    return this.compile(teal);
  }

  /**
   * Zero-fee app calls that add box I/O quota (1 KiB per empty box reference)
   * and 700 opcodes of pooled budget to a group. Each keeps the rest of its
   * eight reference slots free for resources found by simulate.
   */
  async padding(
    count: number,
    emptyBoxRefs = 4,
  ): Promise<algosdk.TransactionWithSigner[]> {
    if (count === 0) return [];
    const appIndex = await this.padApp();
    const suggestedParams = await this.localnet.algod
      .getTransactionParams()
      .do();
    return Array.from({ length: count }, () => ({
      signer: this.funder.txnSigner,
      txn: algosdk.makeApplicationNoOpTxnFromObject({
        sender: this.funder.address,
        appIndex,
        suggestedParams: { ...suggestedParams, flatFee: true, fee: 0n },
        boxes: Array.from({ length: emptyBoxRefs }, () => EMPTY_BOX_REF),
        note: crypto.getRandomValues(new Uint8Array(8)),
      }),
    }));
  }

  private async padApp(): Promise<bigint> {
    if (this.padAppId !== undefined) return this.padAppId;
    const approval = await this.compile("#pragma version 13\npushint 1\n");
    const result = await this.localnet
      .composer()
      .addAppCreate({
        sender: this.funder,
        approvalProgram: approval,
        clearProgram: approval,
        numGlobalInts: 0,
        numGlobalByteSlices: 0,
        numLocalInts: 0,
        numLocalByteSlices: 0,
        feePercent: 1,
      })
      .execute(this.localnet.algod);
    this.padAppId = await createdAppId(this.localnet, result.txIDs[0]);
    return this.padAppId;
  }

  async deploy(
    dir: string,
    name: string,
    templates: Record<string, bigint> = {},
  ): Promise<DelegatableApp> {
    const { localnet } = this;
    const arc56: Arc56 = JSON.parse(
      fs.readFileSync(path.join(dir, `${name}.arc56.json`), "utf8"),
    );
    const approval = await this.program(dir, `${name}.approval`, templates);
    const clear = await this.program(dir, `${name}.clear`, templates);
    const runtime = await this.program(
      dir,
      `${name}__runtime.approval`,
      templates,
    );

    // A delegatable app requires a creator with no other apps.
    const creator = await localnet.generateAccount({ fund: 50_000_000n });

    // Programs above four pages need box I/O write quota at creation.
    const programBytes = approval.length + clear.length;
    const extraPages = Math.max(0, Math.ceil(programBytes / PAGE_SIZE) - 1);
    const writeRefs = Math.ceil(
      Math.max(0, programBytes - 4 * PAGE_SIZE) / PAGE_SIZE,
    );
    const { global } = arc56.state.schema;
    const created = await localnet
      .composer()
      .addAppCreate({
        sender: creator,
        approvalProgram: approval,
        clearProgram: clear,
        numGlobalInts: global.ints,
        numGlobalByteSlices: global.bytes,
        numLocalInts: 0,
        numLocalByteSlices: 0,
        extraPages,
        boxes: Array.from({ length: writeRefs }, () => EMPTY_BOX_REF),
        // The designated deployer: msg.sender of a deferred constructor.
        accounts: [this.funder.address],
        feePercent: 1,
      })
      .execute(localnet.algod);
    const appId = await createdAppId(localnet, created.txIDs[0]);
    const appAddress = algosdk.getApplicationAddress(appId);
    const app: DelegatableApp = { name, appId, appAddress, arc56 };

    // Base MBR plus headroom for the boxes the app's storage creates.
    await localnet.fundAccount(appAddress, 10_100_000n);

    // Publish the runtime program into "__cp_$delegate".
    const boxMbr =
      2_500n + 400n * BigInt(DELEGATE_BOX.length + runtime.length) + 1_000n;
    await localnet.fundAccount(appAddress, boxMbr);
    // Writing the box spends I/O quota for its whole size.
    const refs = Math.ceil((runtime.length + 1) / 1024) + 1;
    const padCount = refs <= 6 ? 0 : Math.ceil((refs - 6) / 8);
    const provision = this.method(app, "__provisionChildProg");
    for (let offset = 0; offset < runtime.length; offset += MAX_ARG_CHUNK) {
      const composer = localnet.composer();
      for (const txn of await this.padding(padCount, 8)) {
        composer.addTransaction(txn);
      }
      composer.addMethodCall({
        appID: appId,
        method: provision,
        methodArgs: [
          DELEGATE_BOX,
          BigInt(runtime.length),
          BigInt(offset),
          runtime.slice(offset, offset + MAX_ARG_CHUNK),
        ],
        sender: creator,
        boxes: [{ appIndex: appId, name: DELEGATE_BOX }],
        feePercent: 1,
      });
      await composer.execute(localnet.algod);
    }

    // Freeze the published code and hand the creator to the app.
    await localnet
      .composer()
      .addPayment({
        sender: creator,
        receiver: creator.address,
        amount: 0n,
        rekeyTo: appAddress,
        feePercent: 1,
      })
      .execute(localnet.algod);

    return app;
  }
}

async function createdAppId(localnet: Localnet, txId: string) {
  const info = await localnet.algod.pendingTransactionInformation(txId).do();
  if (info.applicationIndex === undefined) {
    throw new Error(`transaction ${txId} created no application`);
  }
  return info.applicationIndex;
}
