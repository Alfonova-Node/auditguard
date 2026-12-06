#!/usr/bin/env python3
"""Claim USDG from Paxos testnet faucet (api.sandbox.paxos.com).
Usage: paxos_usdg.py <address> [network_key]
Network keys: ETHEREUM SOLANA ARBITRUM_ONE STELLAR XLAYER ROBINHOOD POLYGON_POS MANTLE STABLE BASE
1 request per wallet per day (client-enforced 60s cooldown between requests).
"""
import sys, json, urllib.request, urllib.error

API = 'https://api.sandbox.paxos.com/v2/treasury/faucet/transfers'
LINKS = {
    'ETHEREUM': 'https://sepolia.etherscan.io/address/[address]',
    'ARBITRUM_ONE': 'https://sepolia.arbiscan.io/address/[address]',
    'ROBINHOOD': 'https://explorer.testnet.chain.robinhood.com/address/[address]',
    'MANTLE': 'https://sepolia.mantlescan.xyz/address/[address]',
    'BASE': 'https://sepolia.basescan.org/address/[address]',
    'XLAYER': 'https://www.oklink.com/x-layer-testnet/address/[address]',
    'POLYGON_POS': 'https://amoy.polygonscan.com/address/[address]',
    'SOLANA': 'https://solscan.io/account/[address]?cluster=devnet',
    'STELLAR': 'https://stellar.expert/explorer/testnet/account/[address]',
    'STABLE': 'https://explorer.stable.io/address/[address]',
}

def claim(address: str, network: str) -> dict:
    body = json.dumps({'token': 'USDG', 'network': network, 'address': address}).encode()
    req = urllib.request.Request(API, data=body, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return {'status': resp.status, 'body': resp.read().decode()[:300]}
    except urllib.error.HTTPError as e:
        return {'status': e.code, 'body': e.read().decode()[:300]}

if __name__ == '__main__':
    addr, net = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else 'ARBITRUM_ONE')
    out = claim(addr, net)
    print(json.dumps(out))
    print('explorer:', LINKS.get(net, '').replace('[address]', addr))
