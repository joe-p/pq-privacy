import { beforeAll, describe, expect, it } from "vitest";
import { SIGNAL_COUNTS, pendingBoxMbr } from "../src/tee-verifier";
import {
  bootstrap,
  currentEpoch,
  deployApp,
  deposit,
  depositNote,
  getProoflessRelayer,
  getProoflessVerifier,
  lastRoot,
  localnet,
  ownerChainAddressField,
  requireLocalnet,
  sealEpoch,
  teeVerifierKeys,
  signerPayment,
  spend,
  stageStatement,
  teeAttestation,
  verifierNoteTxn,
  withdraw,
} from "./helpers";

beforeAll(async () => {
  await requireLocalnet();
});

describe("PrivacyPool e2e", () => {
  it("bootstraps the tree and seeds the empty root", async () => {
    const { appClient, creator, sender } = await deployApp();

    await bootstrap(appClient, creator, [sender]);

    const tree = await appClient.state.keys.utxoState();
    expect(tree.treeIndex).toBe(0n);
    expect(tree.epochId).toBe(0n);
    expect(tree.rootCounter).toBe(1n);

    const emptyRoot = await lastRoot(appClient);
    expect(emptyRoot).not.toBe(0n);

    // Fund the spend fee with a real note, then spend against the empty root
    // that is still present in the recent-root cache.
    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });

    // The empty root must be spendable immediately after bootstrap.
    await spend(appClient, sender, {
      utxoRoots: [emptyRoot],
      nullifiers: [1n, 2n],
      utxoLeaves: [3n, 4n],
    });

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(3n);
    expect((await appClient.state.global()).keys.poolLiability).toBe(0n);
    expect(await lastRoot(appClient)).not.toBe(emptyRoot);

    // The app covered the group fee, so the zero-balance sender is still empty.
    expect(
      (await localnet.algod.accountInformation(sender.address.toString()).do())
        .amount,
    ).toBe(0n);
  });

  it("keeps the empty root unchanged when appending a zero leaf", async () => {
    const { appClient, creator, sender } = await deployApp();

    await bootstrap(appClient, creator, [sender]);
    const emptyRoot = await lastRoot(appClient);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });
    await spend(appClient, sender, {
      utxoRoots: [emptyRoot],
      nullifiers: [5n, 6n],
      utxoLeaves: [0n, 0n],
    });

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(3n);
    expect((await appClient.state.global()).keys.poolLiability).toBe(0n);
    expect(await lastRoot(appClient)).toBe(emptyRoot);
  });

  it("rejects bootstrapping an already initialized tree", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(bootstrap(appClient, creator, [sender])).rejects.toThrow(
      /tree already bootstrapped/,
    );
  });

  it("rejects bootstrapping from an account other than the creator", async () => {
    const { appClient, sender } = await deployApp();
    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(bootstrap(appClient, other, [sender])).rejects.toThrow(
      /must be bootstrapped by creator/,
    );
  });

  it("authorizes every sender supplied at bootstrap", async () => {
    const { appClient, creator, sender } = await deployApp();
    const secondSender = await localnet.generateAccount({ fund: 0n });
    await bootstrap(appClient, creator, [sender, secondSender]);

    expect(await teeVerifierKeys(appClient)).toEqual(
      expect.arrayContaining([
        sender.address.toString(),
        secondSender.address.toString(),
      ]),
    );

    await deposit(appClient, creator, secondSender, {
      amount: 100_000n,
      utxoLeaf: 15n,
    });
    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(1n);
  });

  it("records nullifiers and appends output leaves", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const emptyRoot = await lastRoot(appClient);
    const nullifiers = [11n, 12n];
    const utxoLeaves = [13n, 14n];

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });
    await spend(appClient, sender, {
      utxoRoots: [emptyRoot],
      nullifiers,
      utxoLeaves,
    });

    const tree = await appClient.state.keys.utxoState();
    expect(tree.treeIndex).toBe(3n);
    expect(tree.rootCounter).toBe(4n);
    expect((await appClient.state.global()).keys.poolLiability).toBe(0n);
    expect(await lastRoot(appClient)).not.toBe(emptyRoot);

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([...nullifiers]));
  });

  it("rejects a nullifier that has already been spent", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const nullifiers = [21n, 22n];
    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers,
      utxoLeaves: [23n, 24n],
    });

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers,
        utxoLeaves: [25n, 26n],
      }),
    ).rejects.toThrow(/Nullifier already exists/);
  });

  it("rejects a root that is not in the recent-root cache", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [123_456_789n],
        nullifiers: [31n, 32n],
        utxoLeaves: [33n, 34n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("accepts a sealed epoch root after rotation", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 201n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);

    await sealEpoch(appClient, sender, creator);

    const afterSeal = await appClient.state.keys.utxoState();
    expect(afterSeal.epochId).toBe(sealedEpoch + 1n);
    expect(afterSeal.treeIndex).toBe(0n);

    // Rotation clears the recent-root cache, so this root can only be accepted
    // through the sealed epoch box.
    expect(await appClient.state.keys.utxoRootCache()).not.toContain(sealedRoot);
    const sealedBox = await appClient.state.maps.utxoEpochBoxes.value(sealedEpoch / 32n);
    expect(sealedBox[Number(sealedEpoch % 32n)]).toBe(sealedRoot);

    await spend(appClient, sender, {
      utxoRoots: [sealedRoot],
      epochs: [sealedEpoch, sealedEpoch],
      nullifiers: [202n, 2021n],
      utxoLeaves: [203n, 2031n],
    });

    const stored = await appClient.state.box();
    const storedNullifiers = stored.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([202n]));
  });

  it("spends notes from different epochs with one root per input", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 300_000n,
      utxoLeaf: 301n,
    });
    const firstEpoch = await currentEpoch(appClient);
    const firstRoot = await lastRoot(appClient);

    await sealEpoch(appClient, sender, creator);

    await deposit(appClient, creator, sender, {
      amount: 400_000n,
      utxoLeaf: 302n,
    });
    const secondEpoch = await currentEpoch(appClient);
    const secondRoot = await lastRoot(appClient);

    expect(firstEpoch).not.toBe(secondEpoch);
    expect(firstRoot).not.toBe(secondRoot);

    await spend(appClient, sender, {
      utxoRoots: [firstRoot, secondRoot],
      epochs: [firstEpoch, secondEpoch],
      nullifiers: [303n, 304n],
      utxoLeaves: [305n, 306n],
    });

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(3n);

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([303n, 304n]));
  });

  it("rejects a sealed root presented with the wrong epoch", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 500n,
      utxoLeaf: 401n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);

    await sealEpoch(appClient, sender, creator);

    // The root is sealed under the previous epoch, not the current one.
    await expect(
      spend(appClient, sender, {
        utxoRoots: [sealedRoot],
        epochs: [sealedEpoch + 1n, sealedEpoch + 1n],
        nullifiers: [402n, 4021n],
        utxoLeaves: [403n, 4031n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("rejects a note of the wrong shape and a mismatched epoch count", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const root = await lastRoot(appClient);

    // The verifier note carries two roots, two nullifiers, two leaves, the fee
    // and the owner address. Anything else is a different circuit.
    await expect(
      spend(appClient, sender, {
        utxoRoots: [root],
        epochs: [0n, 0n],
        nullifiers: [501n],
        utxoLeaves: [502n],
      }),
    ).rejects.toThrow(/unexpected public input count/);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [root, root],
        epochs: [0n],
        nullifiers: [503n, 5031n],
        utxoLeaves: [504n, 5041n],
      }),
    ).rejects.toThrow(/Epoch count must match input count/);
  });

  it("withdraws from a sealed epoch root after rotation", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 400_000n,
      utxoLeaf: 601n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);
    await sealEpoch(appClient, sender, creator);

    // A sealed-epoch withdrawal touches eight boxes (two nullifiers, the epoch
    // box, the two authorization boxes and the three tree boxes) plus the
    // recipient account, which is one reference over the AVM's per-call limit of
    // eight. Paying the pool needs no account reference, so this still exercises
    // the sealed-root path; a real recipient needs the tree boxes merged or an
    // AVM access list.
    const recipient = appClient.appAddress;
    await withdraw(appClient, sender, {
      utxoRoots: [sealedRoot],
      epochs: [sealedEpoch, sealedEpoch],
      nullifiers: [602n, 6021n],
      utxoLeaves: [603n],
      recipient: recipient.toString(),
      amount: 200_000n,
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([602n]));
  });

  it("rejects spends from an account other than the authorized verifier", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(
      spend(appClient, other, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [41n, 42n],
        utxoLeaves: [43n, 44n],
      }),
    ).rejects.toThrow(/txn must be sent from authorized verifier/);
  });

  it("spends notes bound to the signing account", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    // Fund the spend fee with a real note so the burned input value covers it.
    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });

    // The contract only sees the owner chain address the proof reveals; a
    // spend whose revealed address matches the authorization transaction's
    // sender is allowed.
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers: [411n, 412n],
      utxoLeaves: [413n, 414n],
      ownerChainAddress: ownerChainAddressField(sender),
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([411n, 412n]));
  });

  it("rejects an owner chain address that does not match the authorization sender", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [421n, 422n],
        utxoLeaves: [423n, 424n],
        // The proof reveals the TEE account, but the grouped authorization
        // payment comes from a different account.
        ownerChainAddress: ownerChainAddressField(sender),
        ownerChainAddressSigner: other,
      }),
    ).rejects.toThrow(/owner chain address does not match txn sender/);
  });

  it("spends notes created without an owner chain address", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });

    // The zero address is a deliberate opt-out: no on-chain address binding is
    // checked, so the spend only relies on the zero-knowledge proof.
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers: [431n, 432n],
      utxoLeaves: [433n, 434n],
      ownerChainAddress: 0n,
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([431n, 432n]));
  });

  it("rejects a fee that does not cover nullifier box storage", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        fee: 0n,
        nullifiers: [51n, 52n],
        utxoLeaves: [53n, 54n],
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });

  it("rejects fee coverage that does not cover the network fee", async () => {
    const { appClient, creator, sender, appAddress } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 300_000n,
      utxoLeaf: 55n,
    });

    // Measure the storage cost of two nullifier boxes from a valid spend, then
    // leave only 1 µALGO above that cost as fee coverage on the next spend.
    const accountBefore = await localnet.algod
      .accountInformation(appAddress.toString())
      .do();
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [56n, 57n],
      utxoLeaves: [58n, 59n],
    });
    const accountAfter = await localnet.algod
      .accountInformation(appAddress.toString())
      .do();
    const nullifierMbr = accountAfter.minBalance - accountBefore.minBalance;
    expect(nullifierMbr).toBeGreaterThan(0n);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        fee: nullifierMbr + 1n,
        nullifiers: [551n, 552n],
        utxoLeaves: [553n, 554n],
      }),
    ).rejects.toThrow(/Coverage does not cover network fee/);
  });

  it("appends a deposit note and only accepts deposits from the authorized verifier", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const beforeRoot = await lastRoot(appClient);
    await deposit(appClient, creator, sender, {
      amount: 100n,
      utxoLeaf: 61n,
    });

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(1n);
    expect(await lastRoot(appClient)).not.toBe(beforeRoot);

    // Staging is permissionless, but applying is not: the pool only accepts the
    // configured TEE verifier, which is what makes the attestation meaningful.
    const other = await localnet.generateAccount({ fund: 1_000_000n });
    const publicInputs = depositNote({ utxoLeaf: 62n, depositAmount: 100n });
    await stageStatement(appClient, "deposit", await getProoflessRelayer(), publicInputs);

    await expect(
      appClient.call.deposit({
        sender: other,
        note: teeAttestation(publicInputs),
        args: {
          payment: {
            sender: other,
            receiver: appClient.appAddress,
            amount: 100n,
          },
        },
      }),
    ).rejects.toThrow(/txn must be sent from authorized verifier/);
  });

  it("rejects staging the same statement twice", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const publicInputs = depositNote({ utxoLeaf: 900n, depositAmount: 100n });
    const stager = await getProoflessRelayer();
    await stageStatement(appClient, "deposit", stager, publicInputs);

    await expect(
      stageStatement(appClient, "deposit", stager, publicInputs),
    ).rejects.toThrow(/statement is already pending/);
  });

  it("rejects a stage payment that does not fund the pending box", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const stager = await getProoflessRelayer();
    const publicInputs = depositNote({ utxoLeaf: 901n, depositAmount: 100n });
    const zkVerifierTxn = await verifierNoteTxn(
      await getProoflessVerifier(),
      publicInputs,
    );
    const shortPayment = await signerPayment(stager, appClient.appAddress, {
      amount: pendingBoxMbr(SIGNAL_COUNTS.deposit) - 1n,
    });

    await expect(
      localnet
        .composer()
        .addPayment({
          sender: stager,
          receiver: stager.address.toString(),
          amount: 0n,
          feePercent: 1,
        })
        .addMethodCall(
          appClient.params.stageDeposit({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn, mbrPayment: shortPayment },
          }),
        )
        .execute(localnet.algod),
    ).rejects.toThrow(/pending box MBR payment must match the box cost/);
  });

  it("rejects a zero-value deposit", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      deposit(appClient, creator, sender, { amount: 0n, utxoLeaf: 63n }),
    ).rejects.toThrow(/Deposit amount must be positive/);
  });

  it("rejects a deposit payment sent somewhere other than the app", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const other = await localnet.generateAccount({ fund: 0n });

    await expect(
      deposit(appClient, creator, sender, {
        amount: 200_000n,
        paymentReceiver: other.address.toString(),
        utxoLeaf: 65n,
      }),
    ).rejects.toThrow(/Deposit payment must be sent to app/);
  });

  it("withdraws to a recipient, records nullifiers, and appends change", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 500_000n,
      utxoLeaf: 74n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });
    const nullifiers = [71n, 72n];
    const utxoLeaves = [73n];

    await withdraw(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers,
      utxoLeaves,
      recipient: recipient.address.toString(),
      amount: 200_000n,
    });

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(2n);
    expect((await appClient.state.global()).keys.poolLiability).toBe(100_000n);
    expect(await lastRoot(appClient)).not.toBe(0n);

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([...nullifiers]));
  });

  it("rejects a zero-value withdrawal", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [81n, 82n],
        utxoLeaves: [83n],
        recipient: recipient.address.toString(),
        amount: 0n,
      }),
    ).rejects.toThrow(/Withdrawal amount must be positive/);
  });

  it("rejects a withdrawal that exceeds tracked note liability", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    await deposit(appClient, creator, sender, {
      amount: 100_000n,
      utxoLeaf: 90n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [91n, 92n],
        utxoLeaves: [93n],
        recipient: recipient.address.toString(),
        amount: 100_000_000n,
      }),
    ).rejects.toThrow(/Pool liability underflow/);
  });

  it("tracks pool liability across spends and withdrawals with change", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      utxoLeaf: 801n,
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(
      1_000_000n,
    );

    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [802n, 8021n],
      utxoLeaves: [803n, 8031n],
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(800_000n);

    const recipient = await localnet.generateAccount({ fund: 0n });
    await withdraw(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [804n, 8041n],
      utxoLeaves: [805n],
      recipient: recipient.address.toString(),
      amount: 250_000n,
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(350_000n);
  });

  it("requires epoch box storage to be funded separately from deposits", async () => {
    // Fund only enough for the initial tree plus less slack than an epoch box
    // needs, then add two 1-ALGO deposits. Sealing would have to consume note
    // backing to pay for the epoch box.
    const { appClient, creator, sender, appAddress } =
      await deployApp({ funding: 1_500_000n });
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      utxoLeaf: 701n,
    });
    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      utxoLeaf: 702n,
    });

    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);
    const beforeFailedSeal = await appClient.state.keys.utxoState();

    await expect(sealEpoch(appClient, sender, creator)).rejects.toThrow(
      /Epoch storage must be funded separately from deposits/,
    );

    const afterFailedSeal = await appClient.state.keys.utxoState();
    expect(afterFailedSeal.epochId).toBe(beforeFailedSeal.epochId);
    expect(afterFailedSeal.treeIndex).toBe(beforeFailedSeal.treeIndex);
    expect((await appClient.state.global()).keys.poolLiability).toBe(
      2_000_000n,
    );
    expect(await lastRoot(appClient)).toBe(sealedRoot);

    // A separate operator top-up covers the epoch box MBR without touching the
    // deposited principal.
    await localnet
      .composer()
      .addPayment({
        sender: creator,
        receiver: appAddress,
        amount: 700_000n,
        feePercent: 1,
      })
      .execute(localnet.algod);

    await sealEpoch(appClient, sender, creator);

    // The sealed note remains withdrawable after paying for the new storage.
    const recipient = appClient.appAddress;
    await withdraw(appClient, sender, {
      utxoRoots: [sealedRoot],
      epochs: [sealedEpoch, sealedEpoch],
      fee: 200_000n,
      nullifiers: [703n, 7031n],
      utxoLeaves: [0n],
      recipient: recipient.toString(),
      amount: 1_800_000n,
    });
  });

  it("rejects a withdrawal fee that does not cover nullifier box storage", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    await deposit(appClient, creator, sender, {
      amount: 100_000n,
      utxoLeaf: 100n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        fee: 0n,
        nullifiers: [101n, 102n],
        utxoLeaves: [103n],
        recipient: recipient.address.toString(),
        amount: 1_000n,
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });
});
