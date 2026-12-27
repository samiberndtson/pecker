# Pecker

Pecker is a highly concurent port scanner written in Go that can scan all 65535 ports of a host in a couple of seconds. It also accepts a network in CIDR notation as input making it possible to map out complete networks.

## Usage

### Installation
```bash
go install https://github.com/samiberndtson/pecker/cmd/pecker@latest
```

### Examples

#### Show help text
```bash
pecker -h
```

#### Do a full portscan
```bash
pecker 192.168.88.1
```

#### Portscan a whole network
```bash
pecker 192.168.88.0/24
```

#### Portscan specific ranges of ports of a host
```bash
pecker -p21-22,80,443 example.com
```

## License
Pecker is open source software licensed under GPLv3. The full GPLv3 license can be found in can be found in the [license file](COPYING).
