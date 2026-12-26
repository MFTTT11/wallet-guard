"""wallet-guard: read-only checks for risky approvals, delegates and fake tokens.

  python3 -m wallet_guard evm-approvals --chain base --owner 0x... --last-blocks 5000
  python3 -m wallet_guard evm-nft-approvals --chain ethereum --owner 0x... --last-blocks 5000
  python3 -m wallet_guard evm-token --chain ethereum --token 0x...
  python3 -m wallet_guard solana-scan --owner <address>          # SPL + Token-2022 account and mint risks
  python3 -m wallet_guard solana-mint --mint <mint>              # one mint: extensions, authorities, fake stablecoin
  python3 -m wallet_guard serve --pay-to 0x... --price 0.01 --network base   # optional x402 paid API
"""
from __future__ import annotations

import argparse
import http.server
import json
import sys
import urllib.parse

from . import __version__, evm, report, rpc, solana, x402


def _emit(cmd, data, fmt='json', output_path=None):
    if fmt == 'markdown':
        text = report.to_markdown(cmd, data)
    elif fmt == 'sarif':
        text = json.dumps(report.to_sarif(cmd, data), indent=2, ensure_ascii=False) + '\n'
    else:
        text = json.dumps(data, indent=2, ensure_ascii=False) + '\n'
    if output_path:
        with open(output_path, 'w', encoding='utf-8') as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


def _has_risk(cmd, result):
    if result.get('incomplete'):
        return True
    if cmd in ('evm-approvals', 'evm-nft-approvals'):
        return any(a.get('flags') for a in result.get('approvals', []))
    if cmd == 'evm-token':
        return bool(result.get('flags'))
    if cmd in ('solana-scan', 'solana-delegates'):
        return bool(result.get('accounts'))
    if cmd == 'solana-mint':
        return any(f.get('severity') != 'expected' for f in result.get('flags', []))
    return False


def make_handler(pay_to, price, network, facilitator_url):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(url.query))
            if url.path != '/token' or 'chain' not in q or 'token' not in q:
                return self._send(404, {'error': 'use /token?chain=<chain>&token=<address>'}, {})
            resource = f'http://{self.headers.get("Host", "localhost")}{self.path}'
            req = x402.requirements(resource, pay_to, price, network)
            try:
                status, body, extra = x402.handle(self.headers.get('X-PAYMENT'), req,
                                                  lambda: evm.token_info(q['chain'], q['token']), facilitator_url)
            except (ValueError, KeyError, rpc.RpcError, OSError) as exc:
                status, body, extra = 400, {'error': type(exc).__name__}, {}
            self._send(status, body, extra)

        def _send(self, status, body, extra):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass
    return Handler


def _add_common_scan_args(parser):
    parser.add_argument('--rpc-url', default=None, help='custom JSON-RPC endpoint URL')
    parser.add_argument('--format', choices=('json', 'markdown', 'sarif'), default='json', help='output format (default: json)')
    parser.add_argument('--output', default=None, help='write formatted report to file instead of stdout')
    parser.add_argument('--fail-on-risk', action='store_true', help='exit with code 2 when risk flags or incomplete scans are reported')


def _add_evm_range_args(parser):
    parser.add_argument('--chain', choices=sorted(rpc.EVM_RPC), required=True)
    parser.add_argument('--owner', required=True)
    parser.add_argument('--from-block', type=int, default=None)
    parser.add_argument('--to-block', type=int, default=None)
    parser.add_argument('--last-blocks', type=int, default=None, help='scan the latest N blocks instead of --from-block/--to-block')
    parser.add_argument('--step', type=int, default=2000, help='block chunk size for eth_getLogs (default: 2000)')
    _add_common_scan_args(parser)


def main(argv=None):
    p = argparse.ArgumentParser(prog='wallet-guard', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    sub = p.add_subparsers(dest='cmd', required=True)

    _add_evm_range_args(sub.add_parser('evm-approvals'))
    _add_evm_range_args(sub.add_parser('evm-nft-approvals'))

    t = sub.add_parser('evm-token')
    t.add_argument('--chain', choices=sorted(rpc.EVM_RPC), required=True)
    t.add_argument('--token', required=True)
    _add_common_scan_args(t)

    s = sub.add_parser('solana-scan', aliases=['solana-delegates'])
    s.add_argument('--owner', required=True)
    _add_common_scan_args(s)

    m = sub.add_parser('solana-mint')
    m.add_argument('--mint', required=True)
    _add_common_scan_args(m)

    v = sub.add_parser('serve')
    v.add_argument('--pay-to', required=True)
    v.add_argument('--price', default='0.01')
    v.add_argument('--network', default='base', choices=sorted(x402.USDC))
    v.add_argument('--port', type=int, default=8402)
    v.add_argument('--host', default='127.0.0.1')
    v.add_argument('--facilitator', default='https://x402.org/facilitator')

    args = p.parse_args(argv)
    try:
        if args.cmd in ('evm-approvals', 'evm-nft-approvals'):
            lo, hi = evm.resolve_block_range(
                args.chain, args.from_block, args.to_block, last_blocks=args.last_blocks, url=args.rpc_url
            )
            fn = evm.approvals if args.cmd == 'evm-approvals' else evm.nft_approvals
            result = fn(args.chain, args.owner, lo, hi, step=args.step, url=args.rpc_url)
        elif args.cmd == 'evm-token':
            result = evm.token_info(args.chain, args.token, url=args.rpc_url)
        elif args.cmd in ('solana-scan', 'solana-delegates'):
            result = solana.scan(args.owner, url=args.rpc_url or rpc.SOLANA_RPC)
        elif args.cmd == 'solana-mint':
            result = solana.mint_report(args.mint, url=args.rpc_url or rpc.SOLANA_RPC)
        else:
            evm._addr(args.pay_to)
            server = http.server.ThreadingHTTPServer((args.host, args.port), make_handler(args.pay_to, args.price, args.network, args.facilitator))
            print(f'wallet-guard x402 API on http://{args.host}:{args.port}/token', file=sys.stderr)
            server.serve_forever()
            return 0
        _emit(args.cmd, result, fmt=args.format, output_path=args.output)
        if getattr(args, 'fail_on_risk', False) and _has_risk(args.cmd, result):
            return 2
    except (ValueError, rpc.RpcError, OSError) as exc:
        print(json.dumps({'error': f'{type(exc).__name__}: {exc}'[:300]}), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
