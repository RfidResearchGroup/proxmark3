# EMV commands
<a id="top"></a>

Notes on EMV works on Proxmark3

# Table of Contents
- [EMV commands](#emv-commands)
- [Table of Contents](#table-of-contents)
    - [EMV Implemented parts](#emv-implemented-parts)
    - [Working parts of qVSDC](#working-parts-of-qvsdc)
    - [`not implemented` parts of EMV](#not-implemented-parts-of-emv)
    - [Commands](#commands)
    - [VISA(r) transactions](#visar-transactions)
    - [Mastercard(r) transactions](#mastercardr-transactions)
    - [all commands](#all-commands)
    - [Useful links](#useful-links)
    - [EMV kernels](#emv-kernels)



### EMV Implemented parts
^[Top](#top)

- Get ATR|ATS
- Get AID by PSE (`emv pse`)
- Get AID by application list (`emv search`)
- Select application (`emv select`)
- Format PDOL (look at next part)
- Execute GPO (`emv gpo` this step and format PDOL)
- Get records from AFL (`emv readrec`)
- Make SDA (check records from GPO)
- Make DDA (`emv challenge` `emv intauth`)
- Check PIN (`not implemented`)
- Fill CDOL1 and CDOL2 (look at next part)
- Execute AC1 (with CDA support) (`emv genac`)
- Check ARQC (bank part) (`not implemented`)
- Make ARPC (bank part) (`not implemented`)
- Execute external authenticate (`not implemented`)
- Execute AC2 (with CDA support) (`not implemented`)
- Check ARQC cryptogram (`not implemented`)
- Issuer scripts processing (`not implemented`)

### Working parts of qVSDC
^[Top](#top)

- Get ATR|ATS
- Get AID by PSE (`emv pse`)
- Get AID by application list (`emv search`)
- Select application (`emv select`)
- Format PDOL (look at next part)
- Execute GPO (`emv gpo` this step and format PDOL)
- Get records from AFL (`emv readrec`)
- Make fDDA (`emv challenge` `emv intauth`)
- External authenticate command (`not implemented`)
- Issuer scripts processing (`not implemented`)

### `not implemented` parts of EMV
^[Top](#top)

They can be implemented, but it needs to know issuer's card keys (usually 3DES) and now this parts can be tested only on special test cards.

### Commands
^[Top](#top)

All this commands are parts of command `emv exec`. 
command `emv exec` executes EMV transaction. it have parameters:
```
    -j, --jload      Load transaction parameters from `emv/defparams.json` file.
    --forceaid       Force search AID. Search AID instead of execute PPSE.
    By default:      Transaction type - MSD
    -v, --qvsdc      Transaction type - qVSDC or M/Chip.
    -c, --qvsdccda   Transaction type - qVSDC or M/Chip plus CDA (SDAD generation).
    -x, --vsdc       Transaction type - VSDC. 
    -g, --acgpo      VISA. generate AC from GPO.
    -w, --wired      Send data via contact (iso7816) interface. Contactless interface set by default.
```
It works for VISA(r) and Mastercard(r) transactions. It may work with other EMV payment system's card (and it works in general cases that is described in EMV).

### VISA(r) transactions
^[Top](#top)

MSD - Magnetic Stripe mode
VSDC - contact transaction
qVSDC - contactless transaction

### Mastercard(r) transactions
^[Top](#top)

MSD - Magnetic Stripe mode
M/Chip - contact and contactless transaction

Different cards have different modes on/of and different behavior in them. So needs to check card in all this modes.
MSD - compatibility mode. Now it work always. But it less secure and in near future it will be slowly) disabled.

### all commands
^[Top](#top)

```
-----------      ----------------------- general -----------------------
help             This help
list             List ISO7816 history
test             Perform EMV self tests
-----------      ---------------------- operations ---------------------
challenge        Generate challenge
exec             Executes EMV contactless transaction
genac            Generate ApplicationCryptogram
gpo              Execute GetProcessingOptions
intauth          Internal authentication
pse              Execute PPSE. It selects 2PAY.SYS.DDF01 or 1PAY.SYS.DDF01 directory
reader           Act like an EMV reader
readrec          Read files from card
roca             Extract public keys and run ROCA test
scan             Scan EMV card and save it contents to json file for emulator
search           Try to select all applets from applets list and print installed applets
select           Select applet
```

All main commands are parts of EMV specification. Commands than not described there:

`emv search` skips AIDs rejected by the card. A missing or short contactless SELECT reply gets one retry. If the card still does not answer, the search stops. An application needs a DF name (`84`, 5 to 16 bytes) directly inside its SELECT response template (`6F`). If no usable application is found, the command returns `PM3_ENODATA` and prints `No matching application found`.

For contactless reads, `emv reader` tries applications listed directly in PPSE in priority order and keeps the first matching SELECT reply. If SELECT fails and the reader selects an application from PSE instead, it shows the first rejected AID, the status word and the selected AID.

For Visa Kernel 3, `emv reader` tries qVSDC first when the application requests four bytes of Terminal Transaction Qualifiers (TTQ, `9F66`). It identifies Visa from the full DF name (`84`) returned by SELECT and checks the kernel ID (`9F2A`) in the matching PPSE entry. This also works when PPSE lists only an AID prefix. A PSE fallback keeps the usual profile order.

On contactless cards the reader skips profiles that change none of the requested data. The CDA profile changes byte three of Terminal Capabilities (`9F33`).

`emv reader -v` checks each transaction log record against the log format (`9F4F`). If a record is too short, the reader reports its number and skips it.

`emv reader` tries another profile only when the card rejects GET PROCESSING OPTIONS (GPO). A successful GPO ends profile selection. A contactless application can return its data in GPO without advertising records. A contact application needs an Application File Locator (AFL).

The reader reports invalid AFL entries and failed records, reads the remaining ranges and returns an error for an incomplete read. Files with SFI 1–10 require one record template (`70`). Files with SFI 11–30 may contain several TLVs or proprietary data. Use `--analyze` or `-v` to inspect the data collected and `-a` to see the APDUs.

`emv scan` saves a JSON file after GPO succeeds and all advertised records have been read. A failed read leaves an existing `--merge` file untouched. A contactless application that returns its data in GPO may have no records.

Use `--extract` to decode individual TLVs. For proprietary files (SFI 11–30), `Data.raw` preserves records that contain several TLVs or no decodable TLV.

`emv roca` - extract public keys from cards (part of `emv scan`)

`emv test` runs the offline parser and crypto tests, including checks for TLV encoding and DOL formatting. Add `-l` to run the longer tests as well.

### Useful links
^[Top](#top)

EMV specifications
http://www.emvco.com/specifications.aspx?id=155

Excelent explanation of EMV
http://www.openscdp.org/scripts/emv/index.html

Fully working terminal written in Ruby.
https://code.google.com/p/ruby-pboc2-lib/source/browse/trunk/lib/pboc.rb

EMV kernel written in C++
https://github.com/ntufar/EMV/tree/master/EMV_Library

C EMV library (part of this library uses proxmark)
https://github.com/lumag/emv-tools

Resources (keys, country codes, etc):
https://github.com/binaryfoo/emv-bertlv/tree/master/src/main/resources

### EMV kernels
^[Top](#top)

POS terminal checks card and selects one of EMV kernels and launches it for EMV transaction. Different kernels have different rules to make EMV transaction.

This list from:

EMVco Architecture and General Requirement V2.4 volume A.
EMVco Entry Point specification V2.4 volume B

- EMVco C-1 Kernel 1 V2.4 for some cards with JCB AIDs and some cards with Visa AIDs
- EMVco C-2 Kernel 2 V2.4 for MasterCards AIDs
- EMVco C-3 Kernel 3 V2.4 for Visa AIDs
- EMVco C-4 Kernel 4 V2.4 for American Express AIDs
- EMVco C-5 Kernel 5 V2.4 for JCB AIDs
- EMVco C-6 Kernel 6 V2.4 for Discover AIDs
- EMVco C-7 Kernel 7 V2.4 for UnionPay AIDs
