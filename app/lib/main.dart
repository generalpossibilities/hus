import 'dart:isolate';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'src/caller.dart';
import 'src/chain.dart';
import 'src/hex.dart';
import 'src/identity.dart';
import 'src/native.dart';
import 'src/request.dart';

void main() => runApp(const HusApp());

class HusApp extends StatelessWidget {
  const HusApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'HUS',
    theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
    home: const StartScreen(),
  );
}

/// Loads the identity, then shows either the request from another app or
/// the home screen.
class StartScreen extends StatefulWidget {
  const StartScreen({super.key});

  @override
  State<StartScreen> createState() => _StartScreenState();
}

class _StartScreenState extends State<StartScreen> {
  late final Future<(Uint8List, Map<Object?, Object?>?)> _start = _load();

  Future<(Uint8List, Map<Object?, Object?>?)> _load() async {
    final seed = await Identity(KeystoreSecretStore()).seed();
    return (seed, await Caller.request());
  }

  @override
  Widget build(BuildContext context) => FutureBuilder(
    future: _start,
    builder: (context, snap) {
      if (snap.hasError) {
        return _Message(title: 'HUS could not start', body: '${snap.error}');
      }
      if (!snap.hasData) {
        return const Scaffold(body: Center(child: CircularProgressIndicator()));
      }
      final (seed, extras) = snap.data!;
      if (extras == null) return HomeScreen(seed: seed);
      try {
        return SignupScreen(seed: seed, request: SignupRequest.parse(extras));
      } on FormatException catch (e) {
        return _Message(
          title: 'This request is not valid',
          body: e.message,
          onClose: () => Caller.fail('bad_request'),
        );
      }
    },
  );
}

class HomeScreen extends StatelessWidget {
  final Uint8List seed;
  const HomeScreen({super.key, required this.seed});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('HUS')),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          const Text(
            'HUS lets an app check that you are one unique person, '
            'without telling it who you are. Your secret never leaves this phone.',
          ),
          const SizedBox(height: 16),
          const Text(
            'Test version: scanning is not built yet. When an app asks you to '
            'sign up and you are not enrolled for it, HUS shows the code its '
            'operators need to enrol you. The code is different for every app.',
          ),
        ],
      ),
    );
  }
}

enum _Stage {
  reading,
  ready,

  /// A contract-bound registry: the person decides about the account.
  approve,
  proving,
  notAllowed,
  notEnrolled,
  alreadySignedUp,
  failed,
}

class SignupScreen extends StatefulWidget {
  final Uint8List seed;
  final SignupRequest request;
  const SignupScreen({super.key, required this.seed, required this.request});

  @override
  State<SignupScreen> createState() => _SignupScreenState();
}

class _SignupScreenState extends State<SignupScreen> {
  _Stage _stage = _Stage.reading;
  String? _error;
  Uint8List? _state;
  RegistryInfo? _info;
  LinkState _link = LinkState.none;

  @override
  void initState() {
    super.initState();
    _read();
  }

  Future<void> _read() async {
    final r = widget.request;
    try {
      final payload = await BlockManagerReader(
        Uri.parse(readerUrl),
      ).accountPayload(r.dappId, r.accountId);
      final native = HusNative.open();
      final state = native.accountData(payload);
      final info = native.info(state);
      _info = info;
      if ((info.consumer != null) != (r.account != null)) {
        // Asked with a signal where an account is needed, or the reverse.
        setState(() => _stage = _Stage.notAllowed);
        return;
      }
      if (info.consumer != null) {
        final st = native.linkStatus(
          widget.seed,
          state,
          r.address,
          r.accountAddress!,
        );
        setState(() {
          _state = state;
          _link = st.link;
          _stage = st.enrolled ? _Stage.approve : _Stage.notEnrolled;
        });
        return;
      }
      // The caller first: an app the registry isn't bound to learns nothing
      // about this person, not even whether they are enrolled.
      if (!native.callerAllowed(state, r.caller, r.callerCerts)) {
        setState(() => _stage = _Stage.notAllowed);
        return;
      }
      final st = native.status(widget.seed, state, r.address);
      setState(() {
        _state = state;
        _stage =
            !st.enrolled
                ? _Stage.notEnrolled
                : st.signedUp
                ? _Stage.alreadySignedUp
                : _Stage.ready;
      });
    } catch (e) {
      setState(() {
        _stage = _Stage.failed;
        _error = '$e';
      });
    }
  }

  Future<void> _prove() async {
    setState(() => _stage = _Stage.proving);
    final r = widget.request;
    final seed = widget.seed, state = _state!, signal = r.signal;
    final account = r.accountAddress;
    final address = r.address, caller = r.caller, certs = r.callerCerts;
    final rnd = Random.secure();
    final entropy = Uint8List.fromList(
      List.generate(32, (_) => rnd.nextInt(256)),
    );
    try {
      // The proof takes about a second: off the UI isolate. The library is
      // opened there too (its error string is per thread).
      final (result, nullifier) = await Isolate.run(() {
        final native = HusNative.open();
        return (
          account != null
              ? native.link(seed, state, address, account, entropy)
              : native.signup(
                seed,
                state,
                address,
                caller,
                certs,
                signal!,
                entropy,
              ),
          native.status(seed, state, address).nullifier,
        );
      });
      switch (result.outcome) {
        case SignupOutcome.ok:
          await Caller.succeed(result.body!, nullifier);
        case SignupOutcome.notEnrolled:
          setState(() => _stage = _Stage.notEnrolled);
        case SignupOutcome.alreadySignedUp:
          setState(() => _stage = _Stage.alreadySignedUp);
        case SignupOutcome.wrongApp:
          setState(() => _stage = _Stage.notAllowed);
      }
    } catch (e) {
      setState(() {
        _stage = _Stage.failed;
        _error = '$e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final r = widget.request;
    switch (_stage) {
      case _Stage.reading:
      case _Stage.proving:
        return Scaffold(
          body: Center(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const CircularProgressIndicator(),
                const SizedBox(height: 16),
                Text(
                  _stage == _Stage.reading
                      ? 'Reading the app\'s registry…'
                      : 'Making your proof…',
                ),
              ],
            ),
          ),
        );
      case _Stage.ready:
        return Scaffold(
          appBar: AppBar(title: const Text('Sign up with HUS')),
          body: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '${r.caller} asks you to prove you are a unique person.',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 12),
                const Text(
                  'It learns only that you have not signed up to it before. '
                  'It does not learn who you are, and it cannot link you to '
                  'other apps.',
                ),
                const SizedBox(height: 12),
                Text(
                  'Registry ${r.accountId.substring(0, 12)}… on '
                  '${Uri.parse(readerUrl).host}',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                if (_info?.upgradeAt != null) _UpgradeNote(_info!.upgradeAt!),
                const Spacer(),
                _Choice(yes: 'Prove', onYes: _prove),
              ],
            ),
          ),
        );
      case _Stage.approve:
        return ApproveAccountScreen(
          caller: r.caller,
          account: r.account!,
          contract: hexEncode(_info!.consumer!.sublist(32)),
          link: _link,
          upgradeAt: _info!.upgradeAt,
          onApprove: _prove,
        );
      case _Stage.notAllowed:
        return _Message(
          title: 'This app can\'t ask HUS for a sign-up here',
          body:
              r.account != null
                  ? 'This registry does not take accounts from other apps.'
                  : '${r.caller} is not the app this registry belongs to.',
          onClose: () => Caller.fail('not_allowed'),
        );
      case _Stage.notEnrolled:
        // Shown to the person only: the asking app gets `not_enrolled`, and
        // from a contract's registry, which any app may name, not even that.
        return _Message(
          title: 'You are not enrolled for this app yet',
          body:
              'Enrol with HUS first, then try again. Test version: the '
              'operators enrol this code, which is only for this app.',
          code: hexEncode(
            HusNative.open().identityCommitment(widget.seed, r.address),
          ),
          onClose:
              () =>
                  Caller.fail(r.account != null ? 'cancelled' : 'not_enrolled'),
        );
      case _Stage.alreadySignedUp:
        return _Message(
          title: 'You already signed up to this app',
          body: 'HUS allows one sign-up per person in each app.',
          onClose: () => Caller.fail('already_signed_up'),
        );
      case _Stage.failed:
        return _Message(
          title: 'Something went wrong',
          body: _error ?? '',
          onClose: () => Caller.fail('failed'),
        );
    }
  }
}

/// The person decides which account holds their one place with a contract.
/// Any app may ask for this, so the screen says what is being given away and
/// to whom; nothing goes back to the app until they approve.
class ApproveAccountScreen extends StatelessWidget {
  final String caller;

  /// "dapp_id:account_id".
  final String account;

  /// The contract's account id.
  final String contract;
  final LinkState link;
  final DateTime? upgradeAt;
  final VoidCallback onApprove;
  const ApproveAccountScreen({
    super.key,
    required this.caller,
    required this.account,
    required this.contract,
    required this.link,
    required this.onApprove,
    this.upgradeAt,
  });

  @override
  Widget build(BuildContext context) {
    final (title, effect, button) = switch (link) {
      LinkState.none => (
        'Use this account?',
        'You have one place here as a person. It will be on this account.',
        'Use this account',
      ),
      LinkState.thisAccount => (
        'Renew this account?',
        'Your place is already on this account. This confirms you again.',
        'Renew',
      ),
      LinkState.anotherAccount => (
        'Move to this account?',
        'Your place is on another account now. It moves to this one, and the '
            'other account stops counting as yours.',
        'Move here',
      ),
    };
    return Scaffold(
      appBar: AppBar(title: Text(title)),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              child: ListView(
                children: [
                  Text(
                    '$caller asks for your place with a contract.',
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 12),
                  Text(effect),
                  const SizedBox(height: 12),
                  const Text('Account'),
                  SelectableText(
                    account.split(':').last,
                    style: const TextStyle(fontFamily: 'monospace'),
                  ),
                  const SizedBox(height: 12),
                  const Text(
                    'Approve only if this is your own account. Whoever holds '
                    'it gets what the contract gives you.',
                    style: TextStyle(fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 12),
                  Text(
                    'Contract ${contract.substring(0, 12)}… on '
                    '${Uri.parse(readerUrl).host}. It learns that one unique '
                    'person uses this account, not who you are.',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                  if (upgradeAt != null) _UpgradeNote(upgradeAt!),
                ],
              ),
            ),
            _Choice(yes: button, onYes: onApprove),
          ],
        ),
      ),
    );
  }
}

/// Cancel, or go ahead.
class _Choice extends StatelessWidget {
  final String yes;
  final VoidCallback onYes;
  const _Choice({required this.yes, required this.onYes});

  @override
  Widget build(BuildContext context) => Row(
    children: [
      Expanded(
        child: OutlinedButton(
          onPressed: () => Caller.fail('cancelled'),
          child: const Text('Cancel'),
        ),
      ),
      const SizedBox(width: 12),
      Expanded(child: FilledButton(onPressed: onYes, child: Text(yes))),
    ],
  );
}

/// The operators approved new code for this registry; anyone can check it
/// until the date.
class _UpgradeNote extends StatelessWidget {
  final DateTime at;
  const _UpgradeNote(this.at);

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: Text(
      'The operators plan to change this registry\'s rules on or after '
      '${at.year}-${'${at.month}'.padLeft(2, '0')}-'
      '${'${at.day}'.padLeft(2, '0')}.',
      style: Theme.of(context).textTheme.bodySmall,
    ),
  );
}

class _Message extends StatelessWidget {
  final String title;
  final String body;

  /// Something to copy, shown under the text.
  final String? code;
  final VoidCallback? onClose;
  const _Message({
    required this.title,
    required this.body,
    this.code,
    this.onClose,
  });

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('HUS')),
    body: Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: Theme.of(context).textTheme.titleLarge),
          const SizedBox(height: 12),
          Text(body),
          if (code != null) ...[
            const SizedBox(height: 12),
            SelectableText(
              code!,
              style: const TextStyle(fontFamily: 'monospace'),
            ),
            TextButton.icon(
              icon: const Icon(Icons.copy),
              label: const Text('Copy'),
              onPressed: () => Clipboard.setData(ClipboardData(text: code!)),
            ),
          ],
          const Spacer(),
          if (onClose != null)
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                onPressed: onClose,
                child: const Text('Back to the app'),
              ),
            ),
        ],
      ),
    ),
  );
}
