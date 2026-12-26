import base64
import json
import unittest

from wallet_guard import evm, solana, x402

OWNER = '0x' + '1' * 40
TOKEN = '0x' + '2' * 40
SPENDER = '0x' + '3' * 40
EOA = '0x' + '4' * 40


def _str(s):
    b = s.encode()
    return '0x' + (32).to_bytes(32, 'big').hex() + len(b).to_bytes(32, 'big').hex() + b.ljust(32, b'\0').hex()


class EvmTest(unittest.TestCase):
    def test_unlimited_and_eoa_approvals_are_flagged_zero_skipped(self):
        def call(url, method, params):
            if method == 'eth_getLogs':
                def t(a):
                    return '0x' + '0' * 24 + a[2:]
                return [{'address': TOKEN, 'topics': [evm.APPROVAL_TOPIC, t(OWNER), t(SPENDER)]},
                        {'address': TOKEN, 'topics': [evm.APPROVAL_TOPIC, t(OWNER), t(EOA)]}]
            if method == 'eth_call':
                spender = '0x' + params[0]['data'][-40:]
                return hex(2 ** 256 - 1) if spender == SPENDER else hex(5)
            if method == 'eth_getCode':
                return '0x6080' if params[0] == SPENDER else '0x'
            raise AssertionError(method)
        report = evm.approvals('base', OWNER, 100, 5000, call=call)
        self.assertEqual((report['incomplete'], report['failed_queries'], report['scanned_block_range']), (False, [], [100, 5000]))
        rows = report['approvals']
        self.assertEqual({r['spender']: r['flags'] for r in rows},
                         {SPENDER: ['unlimited allowance'], EOA: ['spender has no contract code (EOA): it can move these tokens directly']})

    def test_failed_queries_make_the_report_incomplete(self):
        from wallet_guard import rpc
        def call(url, method, params):
            if method == 'eth_getLogs' and params[0]['fromBlock'] == hex(2100):
                raise rpc.RpcError('query returned more than 10000 results')
            if method == 'eth_getLogs':
                def t(a):
                    return '0x' + '0' * 24 + a[2:]
                return [{'address': TOKEN, 'topics': [evm.APPROVAL_TOPIC, t(OWNER), t(SPENDER)]}]
            if method == 'eth_call':
                raise OSError('timeout')
            raise AssertionError(method)
        report = evm.approvals('base', OWNER, 100, 4000, call=call)
        self.assertTrue(report['incomplete'])
        self.assertEqual([q['query'] for q in report['failed_queries']], ['eth_getLogs', 'allowance'])
        self.assertEqual(report['approvals'], [])

    def test_fake_usdc_is_flagged(self):
        def call(url, method, params):
            if method == 'eth_getCode':
                return '0x60'
            return _str('USDC') if params[0]['data'] == '0x95d89b41' else _str('USD Coin - visit claim-usdc.io')
        info = evm.token_info('base', TOKEN, call=call)
        self.assertEqual(len(info['flags']), 2)
        self.assertEqual(evm.impersonation_flags('base', evm.CANONICAL['base']['USDC'], 'USDC'), [])

    def test_invalid_address_rejected(self):
        with self.assertRaises(ValueError):
            evm.approvals('base', '0x123', 1, 2, call=lambda *a: [])


USDG = '2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH'
FAKE = 'FakeMint1111111111111111111111111111111111'
OWNER_SOL = 'Ei7wdUkFQPs5kw843NA8kXsPw5qSbNRE3PcSAUoHw7Qb'


def ext(_ext, **state):
    return {'extension': _ext, 'state': state}


REGULATED = [ext('permanentDelegate', delegate='Issuer1'), ext('transferHook', authority='A', programId='Hook1'),
             ext('mintCloseAuthority', closeAuthority='Issuer1')]


class SolanaMintTest(unittest.TestCase):
    def test_unknown_mint_with_token2022_controls_is_high_risk(self):
        info = {'freezeAuthority': 'F1', 'mintAuthority': 'M1', 'extensions': REGULATED + [
            ext('transferFeeConfig', newerTransferFee={'transferFeeBasisPoints': 1500}), ext('defaultAccountState', accountState='frozen')]}
        r = solana.mint_flags(FAKE, info, solana.TOKEN_2022)
        sev = {f['code']: f['severity'] for f in r['flags']}
        self.assertEqual(sev, {'permanent_delegate': 'high', 'transfer_hook': 'medium', 'close_authority': 'medium',
                               'freeze_authority': 'medium', 'mint_authority': 'low', 'transfer_fee': 'high', 'default_frozen': 'high'})

    def test_canonical_usdg_controls_are_expected_not_alarms(self):
        info = {'freezeAuthority': 'F', 'mintAuthority': 'M', 'extensions': REGULATED + [ext('tokenMetadata', symbol='USDG', name='Global Dollar')]}
        r = solana.mint_flags(USDG, info, solana.TOKEN_2022)
        self.assertEqual({f['severity'] for f in r['flags']}, {'expected'})
        self.assertEqual(r['known'], 'USDG (Paxos (Global Dollar))')

    def test_fake_usdc_and_scam_metadata(self):
        info = {'extensions': [ext('tokenMetadata', symbol='USDC', name='USD Coin - claim at usdc-bonus.io')]}
        codes = {f['code'] for f in solana.mint_flags(FAKE, info, solana.TOKEN_2022)['flags']}
        self.assertEqual(codes, {'fake_stablecoin', 'scam_metadata'})


class SolanaScanTest(unittest.TestCase):
    def call(self, fail_mints=False):
        def call(url, method, params):
            if method == 'getTokenAccountsByOwner':
                if params[1]['programId'] == solana.TOKEN:
                    return {'value': [{'pubkey': 'Acc1', 'account': {'data': {'parsed': {'info': {
                        'mint': USDG, 'delegate': 'Bad1', 'delegatedAmount': {'uiAmountString': '50'}, 'tokenAmount': {'uiAmountString': '50'}}}}}},
                        {'pubkey': 'Acc2', 'account': {'data': {'parsed': {'info': {'mint': USDG, 'tokenAmount': {'uiAmountString': '1'}}}}}}]}
                return {'value': [{'pubkey': 'Acc3', 'account': {'data': {'parsed': {'info': {'mint': FAKE, 'tokenAmount': {'uiAmountString': '9'}}}}}}]}
            if method == 'getMultipleAccounts':
                if fail_mints:
                    raise OSError('rate limited')
                infos = {USDG: {'extensions': REGULATED}, FAKE: {'extensions': [ext('permanentDelegate', delegate='X')]}}
                return {'value': [{'owner': solana.TOKEN_2022, 'data': {'parsed': {'type': 'mint', 'info': infos[m]}}} for m in params[0]]}
            raise AssertionError(method)
        return call

    def test_delegate_and_risky_mint_reported_expected_only_mint_hidden(self):
        report = solana.scan(OWNER_SOL, call=self.call())
        self.assertFalse(report['incomplete'])
        self.assertEqual(report['token_accounts'], 3)
        self.assertEqual(sorted(a['account'] for a in report['accounts']), ['Acc1', 'Acc3'])  # Acc2 holds canonical USDG only
        self.assertEqual(report['severity_counts']['high'], 2)  # delegate on Acc1 + permanent delegate of FAKE

    def test_failed_mint_lookup_marks_report_incomplete(self):
        report = solana.scan(OWNER_SOL, call=self.call(fail_mints=True))
        self.assertTrue(report['incomplete'])
        self.assertEqual(report['failed_queries'][0]['query'], 'getMultipleAccounts')


class X402Test(unittest.TestCase):
    def setUp(self):
        self.req = x402.requirements('http://localhost/token', '0x80Be98bED7FB4478135525B47Dc1a181DD164646', '0.01')

    def test_requirements_are_usdc_on_base(self):
        self.assertEqual((self.req['maxAmountRequired'], self.req['asset'], self.req['scheme']),
                         ('10000', '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', 'exact'))

    def test_no_payment_returns_402_without_running(self):
        status, body, _ = x402.handle(None, self.req, lambda: self.fail('must not run'), 'https://f')
        self.assertEqual((status, body['x402Version'], body['accepts'][0]['payTo']), (402, 1, self.req['payTo']))

    def test_verified_and_settled_payment_runs_once(self):
        calls = []
        def post(url, body):
            calls.append(url.rsplit('/', 1)[1])
            return {'isValid': True} if url.endswith('verify') else {'success': True, 'transaction': '0xabc'}
        header = base64.b64encode(json.dumps({'x402Version': 1, 'scheme': 'exact'}).encode()).decode()
        status, body, extra = x402.handle(header, self.req, lambda: {'ok': True}, 'https://f', post)
        self.assertEqual((status, body, calls), (200, {'ok': True}, ['verify', 'settle']))
        self.assertEqual(json.loads(base64.b64decode(extra['X-PAYMENT-RESPONSE']))['transaction'], '0xabc')

    def test_invalid_payment_is_refused(self):
        def post(url, body):
            return {'isValid': False, 'invalidReason': 'insufficient_funds'}
        header = base64.b64encode(b'{}').decode()
        status, body, _ = x402.handle(header, self.req, lambda: self.fail('must not run'), 'https://f', post)
        self.assertEqual((status, body['error']), (402, 'insufficient_funds'))


class EdgeCaseAndCliTest(unittest.TestCase):
    def test_evm_rejects_negative_blocks_and_non_positive_step(self):
        with self.assertRaises(ValueError):
            evm.approvals('base', OWNER, -1, 10, call=lambda *a: [])
        with self.assertRaises(ValueError):
            evm.approvals('base', OWNER, 10, 5, call=lambda *a: [])
        with self.assertRaises(ValueError):
            evm.approvals('base', OWNER, 1, 10, step=0, call=lambda *a: [])

    def test_evm_custom_rpc_url_forwarded(self):
        seen_urls = []

        def call(url, method, params):
            seen_urls.append(url)
            if method == 'eth_getCode':
                return '0x6080'
            return _str('TOKEN')

        custom = 'https://custom-evm-rpc.invalid'
        info = evm.token_info('base', TOKEN, call=call, url=custom)
        self.assertTrue(info['has_code'])
        self.assertTrue(seen_urls and all(u == custom for u in seen_urls))

    def test_evm_token_without_code_flagged(self):
        def call(url, method, params):
            if method == 'eth_getCode':
                return '0x'
            raise ValueError('empty')

        info = evm.token_info('ethereum', TOKEN, call=call)
        self.assertFalse(info['has_code'])
        self.assertIn('no contract code at this address', info['flags'])

    def test_solana_truncated_multiple_accounts_marks_incomplete(self):
        def call(url, method, params):
            if method == 'getTokenAccountsByOwner':
                if params[1]['programId'] == solana.TOKEN:
                    return {'value': [
                        {'pubkey': 'A1', 'account': {'data': {'parsed': {'info': {'mint': USDG, 'tokenAmount': {'uiAmountString': '1'}}}}}},
                        {'pubkey': 'A2', 'account': {'data': {'parsed': {'info': {'mint': FAKE, 'tokenAmount': {'uiAmountString': '2'}}}}}},
                    ]}
                return {'value': []}
            if method == 'getMultipleAccounts':
                # Only returns 1 item for 2 requested mints
                return {'value': [{'owner': solana.TOKEN_2022, 'data': {'parsed': {'type': 'mint', 'info': {'extensions': REGULATED}}}}]}
            raise AssertionError(method)

        report = solana.scan(OWNER_SOL, call=call)
        self.assertTrue(report['incomplete'])
        self.assertEqual(len(report['failed_queries']), 1)
        self.assertEqual(report['failed_queries'][0]['mint'], FAKE)

    def test_solana_frozen_account_and_pausable_mint_flagged(self):
        info = {'extensions': [ext('pausableConfig'), ext('nonTransferable')]}
        codes = {f['code'] for f in solana.mint_flags(FAKE, info, solana.TOKEN_2022)['flags']}
        self.assertEqual(codes, {'pausable', 'non_transferable'})

        def call(url, method, params):
            if method == 'getTokenAccountsByOwner':
                if params[1]['programId'] == solana.TOKEN:
                    return {'value': [{'pubkey': 'Frz1', 'account': {'data': {'parsed': {'info': {
                        'mint': FAKE, 'state': 'frozen', 'tokenAmount': {'uiAmountString': '5'}}}}}}]}
                return {'value': []}
            if method == 'getMultipleAccounts':
                return {'value': [{'owner': solana.TOKEN_2022, 'data': {'parsed': {'type': 'mint', 'info': {}}}}]}
            raise AssertionError(method)

        report = solana.scan(OWNER_SOL, call=call)
        self.assertEqual(report['accounts'][0]['flags'][0]['code'], 'frozen')

    def test_solana_invalid_addresses_rejected(self):
        with self.assertRaises(ValueError):
            solana.scan('not-valid!')
        with self.assertRaises(ValueError):
            solana.mint_report('short')

    def test_rpc_rejects_non_object_json_response(self):
        import io
        from unittest.mock import patch
        from wallet_guard import rpc

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        with patch('urllib.request.urlopen', return_value=_Resp(b'["unexpected"]')):
            with self.assertRaises(rpc.RpcError):
                rpc.call('https://rpc.invalid', 'eth_chainId', [])

    def test_cli_fail_on_risk_exit_codes_and_rpc_url(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from wallet_guard import __main__ as cli

        buf = io.StringIO()
        with patch.object(evm, 'token_info', return_value={'token': TOKEN, 'flags': ['fake']}) as mock_info:
            with redirect_stdout(buf):
                rc = cli.main(['evm-token', '--chain', 'base', '--token', TOKEN, '--rpc-url', 'https://x.invalid', '--fail-on-risk'])
        self.assertEqual(rc, 2)
        mock_info.assert_called_once_with('base', TOKEN, url='https://x.invalid')

        buf2 = io.StringIO()
        with patch.object(solana, 'mint_report', return_value={'mint': USDG, 'flags': [{'severity': 'expected', 'code': 'permanent_delegate', 'text': 'ok'}]}):
            with redirect_stdout(buf2):
                rc_clean = cli.main(['solana-mint', '--mint', USDG, '--fail-on-risk'])
        self.assertEqual(rc_clean, 0)

    def test_cli_returns_1_on_invalid_input(self):
        import io
        from contextlib import redirect_stderr
        from wallet_guard import __main__ as cli

        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.main(['evm-token', '--chain', 'base', '--token', '0xbad'])
        self.assertEqual(rc, 1)
        self.assertIn('ValueError', err.getvalue())


class ReportAndActionTest(unittest.TestCase):
    def test_sarif_output_for_evm_and_incomplete_scan(self):
        from wallet_guard import __version__, report

        evm_result = {
            'chain': 'base',
            'owner': OWNER,
            'scanned_block_range': [100, 200],
            'incomplete': True,
            'failed_queries': [{'query': 'eth_getLogs', 'blocks': [150, 200], 'error': 'RpcError: limit'}],
            'approvals': [
                {'token': TOKEN, 'spender': SPENDER, 'allowance': str(2 ** 256 - 1), 'flags': ['unlimited allowance']},
                {'token': TOKEN, 'spender': EOA, 'allowance': '5', 'flags': ['spender has no contract code (EOA): it can move these tokens directly']},
            ],
        }
        doc = report.to_sarif('evm-approvals', evm_result)
        self.assertEqual(doc['version'], '2.1.0')
        self.assertEqual(doc['$schema'], report.SARIF_SCHEMA)
        run = doc['runs'][0]
        self.assertEqual(run['tool']['driver']['version'], __version__)
        rule_ids = {r['ruleId'] for r in run['results']}
        self.assertEqual(rule_ids, {'WG-INCOMPLETE-SCAN', 'WG-EVM-UNLIMITED', 'WG-EVM-EOA-SPENDER'})
        defined_ids = {r['id'] for r in run['tool']['driver']['rules']}
        self.assertEqual(defined_ids, rule_ids)

    def test_sarif_excludes_expected_solana_controls(self):
        from wallet_guard import report

        sol_mint = {
            'mint': USDG,
            'program': solana.TOKEN_2022,
            'known': 'USDG (Paxos (Global Dollar))',
            'symbol': 'USDG',
            'flags': [
                {'severity': 'expected', 'code': 'permanent_delegate', 'text': 'expected issuer control'},
            ],
        }
        doc = report.to_sarif('solana-mint', sol_mint)
        self.assertEqual(doc['runs'][0]['results'], [])
        self.assertEqual(doc['runs'][0]['tool']['driver']['rules'], [])

        sol_scan = {
            'owner': OWNER_SOL,
            'incomplete': False,
            'failed_queries': [],
            'token_accounts': 1,
            'severity_counts': {'high': 1, 'medium': 0, 'low': 0, 'expected': 1},
            'accounts': [{
                'account': 'Acc1',
                'mint': USDG,
                'amount': '10',
                'flags': [{'severity': 'high', 'code': 'delegate', 'text': 'delegate Bad1'}],
                'mint_report': sol_mint,
            }],
        }
        scan_doc = report.to_sarif('solana-scan', sol_scan)
        self.assertEqual([r['ruleId'] for r in scan_doc['runs'][0]['results']], ['WG-SOL-DELEGATE'])

    def test_markdown_output_covers_all_commands_and_incomplete_warning(self):
        from wallet_guard import report

        md_app = report.to_markdown('evm-approvals', {
            'chain': 'base', 'owner': OWNER, 'scanned_block_range': [1, 10],
            'incomplete': True, 'failed_queries': [{'query': 'eth_getLogs', 'error': 'timeout'}],
            'approvals': [{'token': TOKEN, 'spender': SPENDER, 'allowance': '99', 'flags': ['unlimited allowance']}],
        })
        self.assertIn('WARNING: INCOMPLETE SCAN', md_app)
        self.assertIn('| Token | Spender | Allowance | Flags |', md_app)

        md_tok = report.to_markdown('evm-token', {
            'chain': 'ethereum', 'token': TOKEN, 'has_code': True, 'symbol': 'USDC', 'name': 'Fake', 'flags': ['spoofed'],
        })
        self.assertIn('**Flag:** spoofed', md_tok)

        md_sol = report.to_markdown('solana-scan', {
            'owner': OWNER_SOL, 'token_accounts': 2, 'incomplete': False,
            'severity_counts': {'high': 0, 'medium': 0, 'low': 0}, 'accounts': [],
        })
        self.assertIn('no delegates, risky mint controls', md_sol)

        md_mint = report.to_markdown('solana-mint', {
            'mint': USDG, 'program': solana.TOKEN_2022, 'symbol': 'USDG', 'known': 'USDG',
            'flags': [{'severity': 'expected', 'code': 'permanent_delegate', 'text': 'issuer'}],
        })
        self.assertIn('permanent_delegate', md_mint)

    def test_cli_format_markdown_and_sarif_output_file(self):
        import io
        import os
        import tempfile
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from wallet_guard import __main__ as cli

        fake_tok = {'chain': 'base', 'token': TOKEN, 'has_code': True, 'symbol': 'USDC', 'name': 'Fake USDC', 'flags': ['symbol USDC but not canonical']}
        buf = io.StringIO()
        with patch.object(evm, 'token_info', return_value=fake_tok):
            with redirect_stdout(buf):
                rc = cli.main(['evm-token', '--chain', 'base', '--token', TOKEN, '--format', 'markdown'])
        self.assertEqual(rc, 0)
        self.assertIn('## wallet-guard (`evm-token`)', buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = os.path.join(tmp, 'report.sarif')
            out_buf = io.StringIO()
            with patch.object(evm, 'token_info', return_value=fake_tok):
                with redirect_stdout(out_buf):
                    rc2 = cli.main(['evm-token', '--chain', 'base', '--token', TOKEN, '--format', 'sarif', '--output', sarif_path, '--fail-on-risk'])
            self.assertEqual(rc2, 2)
            self.assertEqual(out_buf.getvalue(), '')
            with open(sarif_path, encoding='utf-8') as fh:
                parsed = json.load(fh)
            self.assertEqual(parsed['version'], '2.1.0')
            self.assertEqual(parsed['runs'][0]['results'][0]['ruleId'], 'WG-EVM-IMPERSONATION')

    def test_github_action_manifest_present(self):
        import pathlib

        action_file = pathlib.Path(__file__).resolve().parent.parent / 'action.yml'
        text = action_file.read_text(encoding='utf-8')
        self.assertIn('using: "composite"', text)
        self.assertIn('python3 -m wallet_guard', text)
        self.assertIn('GITHUB_STEP_SUMMARY', text)


class V06SecurityTest(unittest.TestCase):
    def test_nft_approvals_flags_active_contract_and_eoa_skips_revoked(self):
        revoked_op = '0x' + '5' * 40

        def call(url, method, params):
            if method == 'eth_getLogs':
                def t(a):
                    return '0x' + '0' * 24 + a[2:]
                return [
                    {'address': TOKEN, 'topics': [evm.APPROVAL_FOR_ALL_TOPIC, t(OWNER), t(SPENDER)]},
                    {'address': TOKEN, 'topics': [evm.APPROVAL_FOR_ALL_TOPIC, t(OWNER), t(EOA)]},
                    {'address': TOKEN, 'topics': [evm.APPROVAL_FOR_ALL_TOPIC, t(OWNER), t(revoked_op)]},
                ]
            if method == 'eth_call':
                op = '0x' + params[0]['data'][-40:]
                return '0x' + ('0' * 63 + '0') if op == revoked_op else '0x' + ('0' * 63 + '1')
            if method == 'eth_getCode':
                return '0x6080' if params[0] == SPENDER else '0x'
            raise AssertionError(method)

        rep = evm.nft_approvals('ethereum', OWNER, 100, 200, call=call)
        self.assertFalse(rep['incomplete'])
        self.assertEqual([r['operator'] for r in rep['approvals']], [SPENDER, EOA])
        self.assertEqual(len(rep['approvals'][0]['flags']), 1)
        self.assertEqual(len(rep['approvals'][1]['flags']), 2)
        self.assertIn('EOA', rep['approvals'][1]['flags'][1])

    def test_resolve_block_range_last_blocks_and_validation(self):
        lo, hi = evm.resolve_block_range('base', last_blocks=500, call=lambda *a: hex(1200))
        self.assertEqual((lo, hi), (700, 1200))
        lo_clamped, hi_clamped = evm.resolve_block_range('base', last_blocks=500, call=lambda *a: hex(100))
        self.assertEqual((lo_clamped, hi_clamped), (0, 100))
        with self.assertRaises(ValueError):
            evm.resolve_block_range('base', from_block=1, to_block=10, last_blocks=5, call=lambda *a: hex(100))
        with self.assertRaises(ValueError):
            evm.resolve_block_range('base')

    def test_unicode_homoglyph_and_invisible_spoofing_evm_and_solana(self):
        # Cyrillic 'С' (\u0421) in 'USDС' + zero-width space in 'U\u200bSDC'
        evm_cyrillic = evm.impersonation_flags('base', TOKEN, 'USD\u0421', 'USD Coin')
        self.assertTrue(any('homoglyph' in f for f in evm_cyrillic))

        evm_zw = evm.impersonation_flags('base', TOKEN, 'U\u200bSDC', 'USD Coin')
        self.assertTrue(any('invisible Unicode' in f for f in evm_zw))

        sol_cyrillic = solana.mint_flags(FAKE, {'extensions': [ext('tokenMetadata', symbol='USD\u0421', name='USD Coin')]}, solana.TOKEN_2022)
        self.assertIn('unicode_spoofing', {f['code'] for f in sol_cyrillic['flags']})

        sol_zw = solana.mint_flags(FAKE, {'extensions': [ext('tokenMetadata', symbol='USDC', name='USD\u200b Coin')]}, solana.TOKEN_2022)
        self.assertIn('unicode_spoofing', {f['code'] for f in sol_zw['flags']})

    def test_sarif_and_markdown_for_nft_approvals_and_unicode_spoofing(self):
        from wallet_guard import report

        nft_res = {
            'chain': 'ethereum',
            'owner': OWNER,
            'scanned_block_range': [10, 20],
            'incomplete': False,
            'failed_queries': [],
            'approvals': [{
                'collection': TOKEN,
                'operator': EOA,
                'approved_for_all': True,
                'flags': [
                    'operator approved for all tokens in collection (ApprovalForAll)',
                    'operator has no contract code (EOA): it can transfer all NFTs in this collection directly',
                ],
            }],
        }
        sarif = report.to_sarif('evm-nft-approvals', nft_res)
        rule_ids = {r['ruleId'] for r in sarif['runs'][0]['results']}
        self.assertEqual(rule_ids, {'WG-EVM-NFT-APPROVAL-ALL', 'WG-EVM-NFT-EOA-OPERATOR'})
        md = report.to_markdown('evm-nft-approvals', nft_res)
        self.assertIn('| Collection | Operator | Flags |', md)

        tok_sarif = report.to_sarif('evm-token', {
            'chain': 'base', 'token': TOKEN, 'has_code': True, 'symbol': 'USD\u0421', 'name': 'USD Coin',
            'flags': ["homoglyph symbol 'USD\\u0421' mimics USDC but is not the canonical USDC address on base"],
        })
        self.assertEqual([r['ruleId'] for r in tok_sarif['runs'][0]['results']], ['WG-UNICODE-SPOOFING'])

    def test_rpc_retries_on_http_429_and_fails_fast_on_http_400(self):
        import io
        import urllib.error
        from unittest.mock import patch
        from wallet_guard import rpc

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        sleeps = []
        attempts = {'n': 0}

        def fake_urlopen(req, timeout=20):
            attempts['n'] += 1
            if attempts['n'] == 1:
                raise urllib.error.HTTPError(req.full_url, 429, 'Too Many Requests', {}, None)
            return _Resp(b'{"jsonrpc":"2.0","id":1,"result":"0x10"}')

        with patch('urllib.request.urlopen', side_effect=fake_urlopen):
            res = rpc.call('https://rpc.invalid', 'eth_blockNumber', [], retries=2, backoff=0.25, _sleep=sleeps.append)
        self.assertEqual(res, '0x10')
        self.assertEqual(sleeps, [0.25])

        sleeps2 = []
        with patch('urllib.request.urlopen', side_effect=urllib.error.HTTPError('https://rpc.invalid', 400, 'Bad Request', {}, None)):
            with self.assertRaises(rpc.RpcError):
                rpc.call('https://rpc.invalid', 'eth_blockNumber', [], retries=2, backoff=0.25, _sleep=sleeps2.append)
        self.assertEqual(sleeps2, [])

    def test_cli_evm_nft_approvals_with_last_blocks(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from wallet_guard import __main__ as cli

        sample = {
            'chain': 'ethereum', 'owner': OWNER, 'scanned_block_range': [500, 1000],
            'incomplete': False, 'failed_queries': [],
            'approvals': [{'collection': TOKEN, 'operator': EOA, 'approved_for_all': True, 'flags': ['ApprovalForAll']}],
        }
        buf = io.StringIO()
        with patch.object(evm, 'resolve_block_range', return_value=(500, 1000)) as mock_range, \
             patch.object(evm, 'nft_approvals', return_value=sample) as mock_nft:
            with redirect_stdout(buf):
                rc = cli.main(['evm-nft-approvals', '--chain', 'ethereum', '--owner', OWNER, '--last-blocks', '500', '--fail-on-risk'])
        self.assertEqual(rc, 2)
        mock_range.assert_called_once()
        mock_nft.assert_called_once()


if __name__ == '__main__':
    unittest.main()
