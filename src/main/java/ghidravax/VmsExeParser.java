/*
 * Copyright (c) 2026 atsb
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidravax;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * VAX/VMS Executable & Shareable Image (.EXE) binary parser.
 *
 * Speaks standard OpenVMS VAX image headers (IHDDEF / ISDDEF / IHADEF / IHIDEF / IHSDEF):
 *  - IHD: header size, sub-block offsets, major/minor ID ("02"/"05"), block count, image type
 *  - IHA: primary/secondary/tertiary transfer addresses (entry points)
 *  - IHI: image name, ident/version, linker ID
 *  - IHS: debug (DST) and global symbol table (GST) VBNs & block counts
 *  - ISD: multi-block section list mapping P0/P1 virtual pages, VBNs, demand-zero BSS,
 *    fixup vectors, transfer vectors, and shareable RTL refs (PASRTL, LIBRTL, VAXCRTL, etc.)
 *  - GST: embedded VMS GSD symbol records when linked with /SYMBOLS or shareable images
 */
public class VmsExeParser {

    public static final int VAX_PAGE_SIZE = 512;

    // IHD$B_IMGTYPE
    public static final int IHD_K_EXE = 1;
    public static final int IHD_K_LIM = 2; // Shareable image

    // ISD$L_FLAGS (OpenVMS VAX ISDDEF / SECDEF)
    public static final int ISD_M_GBL      = 0x00000001;
    public static final int ISD_M_CRF      = 0x00000002;
    public static final int ISD_M_DZRO     = 0x00000004;
    public static final int ISD_M_WRT      = 0x00000008;
    public static final int ISD_M_LASTCLU  = 0x00000080;
    public static final int ISD_M_BASED    = 0x00000200;
    public static final int ISD_M_FIXUPVEC = 0x00000400;
    public static final int ISD_M_VECTOR   = 0x00000800;
    public static final int ISD_M_PROTECT  = 0x00001000;

    public static class ImageSection {
        public final int index;
        public final int isdSize;
        public final int pageCount;
        public final long vpx;
        public final long virtualAddress;
        public final int flags;
        public final long vbn; // 1-based 512-byte Virtual Block Number (0 for demand-zero)
        public final String shareableName; // non-empty if ISD_M_GBL references a shareable image
        public byte[] data;

        public ImageSection(int index, int isdSize, int pageCount, long vpx, long virtualAddress,
                            int flags, long vbn, String shareableName) {
            this.index = index;
            this.isdSize = isdSize;
            this.pageCount = pageCount;
            this.vpx = vpx;
            this.virtualAddress = virtualAddress;
            this.flags = flags;
            this.vbn = vbn;
            this.shareableName = shareableName != null ? shareableName : "";
        }

        public long byteSize() { return (long) pageCount * VAX_PAGE_SIZE; }
        public boolean isGlobal()      { return (flags & ISD_M_GBL) != 0; }
        public boolean isDemandZero()  { return (flags & ISD_M_DZRO) != 0 || vbn == 0; }
        public boolean isWritable()    { return (flags & ISD_M_WRT) != 0; }
        public boolean isFixupVector() { return (flags & ISD_M_FIXUPVEC) != 0; }
        public boolean isVector()      { return (flags & ISD_M_VECTOR) != 0; }
        public boolean isCopyOnRef()   { return (flags & ISD_M_CRF) != 0; }

        public String flagsString() {
            List<String> f = new ArrayList<>();
            if (isGlobal()) {
                f.add("GBL");
            }
            if (isCopyOnRef()) {
                f.add("CRF");
            }
            if (isDemandZero()) {
                f.add("DZRO");
            }
            if (isWritable()) {
                f.add("WRT");
            }
            if (isFixupVector()) {
                f.add("FIXUPVEC");
            }
            if (isVector()) {
                f.add("VECTOR");
            }
            if ((flags & ISD_M_BASED) != 0) {
                f.add("BASED");
            }
            return String.join("|", f);
        }
    }

    public static class VmsImage {
        public int headerSize;
        public int activOff;
        public int symDbgOff;
        public int imgIdOff;
        public int patchOff;
        public String majorId = "";
        public String minorId = "";
        public int hdrBlkCnt;
        public int imgType;
        public long linkFlags;
        public long iafVa;

        public String imageName = "";
        public String imageIdent = "";
        public String linkerId = "";

        public final List<Long> transferAddresses = new ArrayList<>();
        public final List<ImageSection> sections = new ArrayList<>();
        public final List<String> referencedShareables = new ArrayList<>();
        public final List<VmsObjParser.Symbol> gstSymbols = new ArrayList<>();

        public long dstVbn;
        public int dstBlks;
        public long gstVbn;
        public int gstBlks;

        public String imageTypeName() {
            if (imgType == IHD_K_EXE) {
                return "Executable (EXE)";
            }
            if (imgType == IHD_K_LIM) {
                return "Shareable Image (SHR)";
            }
            return "Type " + imgType;
        }
    }

    /**
     * Strictly detect whether a byte buffer begins with a valid VAX/VMS .EXE image header (IHD).
     * Carefully rejects Windows PE/MZ, ELF, Mach-O, and VMS .OBJ files.
     */
    public static boolean isVmsImage(byte[] header) {
        if (header == null || header.length < 0x40) {
            return false;
        }
        // Reject MZ (PE/DOS) and ELF immediately
        if (header[0] == 'M' && header[1] == 'Z') {
            return false;
        }
        if (header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F') {
            return false;
        }
        // Reject raw VMS .OBJ (starts with 0x00, 0x00)
        if (header[0] == 0x00 && header[1] == 0x00) {
            return false;
        }

        int ihdSize = u16(header, 0x00);
        int activOff = u16(header, 0x02);
        int symDbgOff = u16(header, 0x04);
        int imgIdOff = u16(header, 0x06);
        int patchOff = u16(header, 0x08);
        int hdrBlkCnt = header[0x10] & 0xff;
        int imgType = header[0x11] & 0xff;

        // Validate major/minor ASCII digits at 0x0A..0x0D (VAX/VMS uses "02" or "01" major ID)
        if (header[0x0a] != '0' || (header[0x0b] != '1' && header[0x0b] != '2' && header[0x0b] != '3')) {
            return false;
        }
        if (header[0x0c] < '0' || header[0x0c] > '9' || header[0x0d] < '0' || header[0x0d] > '9') {
            return false;
        }

        if (hdrBlkCnt < 1 || hdrBlkCnt > 64) {
            return false;
        }
        if (imgType != IHD_K_EXE && imgType != IHD_K_LIM) {
            return false;
        }

        int maxHdrBytes = hdrBlkCnt * VAX_PAGE_SIZE;
        if (ihdSize < 0x30 || ihdSize >= maxHdrBytes || (ihdSize & 1) != 0) {
            return false;
        }
        if (activOff != 0 && (activOff < 0x20 || activOff >= ihdSize)) {
            return false;
        }
        if (symDbgOff != 0 && (symDbgOff < 0x20 || symDbgOff >= ihdSize)) {
            return false;
        }
        if (imgIdOff != 0 && (imgIdOff < 0x20 || imgIdOff >= ihdSize)) {
            return false;
        }
        if (patchOff != 0 && (patchOff < 0x20 || patchOff >= ihdSize)) {
            return false;
        }

        return true;
    }

    public static VmsImage parse(byte[] data) throws IOException {
        if (!isVmsImage(data)) {
            throw new IOException("Not a valid VAX/VMS .EXE image file");
        }

        VmsImage img = new VmsImage();
        img.headerSize = u16(data, 0x00);
        img.activOff   = u16(data, 0x02);
        img.symDbgOff  = u16(data, 0x04);
        img.imgIdOff   = u16(data, 0x06);
        img.patchOff   = u16(data, 0x08);
        img.majorId    = new String(data, 0x0a, 2, StandardCharsets.US_ASCII);
        img.minorId    = new String(data, 0x0c, 2, StandardCharsets.US_ASCII);
        img.hdrBlkCnt  = data[0x10] & 0xff;
        img.imgType    = data[0x11] & 0xff;
        img.linkFlags  = u32(data, 0x20);
        img.iafVa      = u32(data, 0x2c);

        // 1. Parse IHA (Image Header Activator - Transfer Address Array)
        if (img.activOff > 0 && img.activOff + 12 <= data.length) {
            for (int i = 0; i < 3; i++) {
                long tfr = u32(data, img.activOff + i * 4);
                if (tfr != 0L && tfr != 0xffffffffL) {
                    img.transferAddresses.add(tfr);
                }
            }
        }

        // 2. Parse IHI (Image Identification Block)
        if (img.imgIdOff > 0 && img.imgIdOff + 0x40 <= data.length) {
            img.imageName = readCountedString(data, img.imgIdOff, 39);
            img.imageIdent = readCountedString(data, img.imgIdOff + 0x28, 15);
            if (img.imgIdOff + 0x50 <= data.length) {
                img.linkerId = readCountedString(data, img.imgIdOff + 0x40, 15);
            }
        }

        // 3. Parse IHS (Debug & Global Symbol Table Header)
        if (img.symDbgOff > 0 && img.symDbgOff + 12 <= data.length) {
            img.dstVbn  = u32(data, img.symDbgOff);
            img.gstVbn  = u32(data, img.symDbgOff + 4);
            img.dstBlks = u16(data, img.symDbgOff + 8);
            img.gstBlks = u16(data, img.symDbgOff + 10);
        }

        // 4. Parse ISDs (Image Section Descriptors) starting at IHD$W_SIZE
        int hdrLimit = Math.min(data.length, img.hdrBlkCnt * VAX_PAGE_SIZE);
        int pos = img.headerSize;
        int secIdx = 0;
        while (pos + 2 <= hdrLimit) {
            int isdSize = u16(data, pos);
            if (isdSize == 0) {
                break; // End of ISD list
            }
            if (isdSize == 0xffff) {
                // Sentinel: advance to next 512-byte header block
                pos = ((pos / VAX_PAGE_SIZE) + 1) * VAX_PAGE_SIZE;
                continue;
            }
            if (isdSize < 16 || pos + isdSize > hdrLimit) {
                break;
            }
            int pagCnt = u16(data, pos + 2);
            long vpx = u32(data, pos + 4);
            int flags = (int) u32(data, pos + 8);
            long vbn = u32(data, pos + 12);

            // VAX VPN: low 21 bits = page number in P0 (bits 22:21 == 0) or P1 (bits 22:21 == 1)
            long vpn = vpx & 0x001fffffL;
            long region = (vpx >>> 21) & 0x3L;
            long va;
            if (region == 1) {
                // P1 region (0x40000000..0x7FFFFFFF)
                va = 0x40000000L + (vpn * VAX_PAGE_SIZE);
            } else if (region == 2) {
                // S0 system space
                va = 0x80000000L + (vpn * VAX_PAGE_SIZE);
            } else {
                // P0 program space
                va = vpn * VAX_PAGE_SIZE;
            }

            String shareName = "";
            if ((flags & ISD_M_GBL) != 0 && isdSize > 24 && pos + 24 < hdrLimit) {
                // Global/shareable ISD has match control (8 bytes at +16) followed by counted section/image name at +24
                shareName = readCountedString(data, pos + 24, Math.min(39, isdSize - 25));
                if (!shareName.isEmpty()) {
                    img.referencedShareables.add(shareName);
                }
            }

            ImageSection sec = new ImageSection(secIdx++, isdSize, pagCnt, vpx, va, flags, vbn, shareName);
            if (!sec.isGlobal() && pagCnt > 0) {
                int byteLen = pagCnt * VAX_PAGE_SIZE;
                sec.data = new byte[byteLen];
                if (!sec.isDemandZero() && vbn > 0) {
                    long fileOff = (vbn - 1L) * VAX_PAGE_SIZE;
                    if (fileOff >= 0 && fileOff < data.length) {
                        int avail = (int) Math.min(byteLen, data.length - fileOff);
                        System.arraycopy(data, (int) fileOff, sec.data, 0, avail);
                    }
                }
            }
            img.sections.add(sec);
            pos += isdSize;
        }

        // 5. Parse Embedded Global Symbol Table (GST) if present
        if (img.gstVbn > 0 && img.gstBlks > 0) {
            long gstOff = (img.gstVbn - 1L) * VAX_PAGE_SIZE;
            long gstLen = (long) img.gstBlks * VAX_PAGE_SIZE;
            if (gstOff >= 0 && gstOff < data.length) {
                int avail = (int) Math.min(gstLen, data.length - gstOff);
                parseGstSymbols(data, (int) gstOff, (int) gstOff + avail, img.gstSymbols);
            }
        }

        return img;
    }

    private static void parseGstSymbols(byte[] data, int start, int end, List<VmsObjParser.Symbol> out) {
        // GST contains RMS variable-length VMS OBJ records (OBJ$C_GSD = 0x01)
        int pos = start;
        while (pos + 2 <= end) {
            int rlen = u16(data, pos);
            pos += 2;
            if (rlen == 0 || rlen == 0xffff) {
                // End of block padding
                pos = ((pos / VAX_PAGE_SIZE) + 1) * VAX_PAGE_SIZE;
                continue;
            }
            if (pos + rlen > end) {
                break;
            }
            int recEnd = pos + rlen;
            int rtype = data[pos] & 0xff;
            if (rtype == VmsObjParser.OBJ_C_GSD) {
                int q = pos + 1;
                while (q + 5 <= recEnd) {
                    int sub = data[q] & 0xff;
                    if (sub == VmsObjParser.GSD_C_SYM || sub == VmsObjParser.GSD_C_EPM || sub == VmsObjParser.GSD_C_PRO) {
                        int dtype = data[q + 1] & 0xff;
                        int flags = u16(data, q + 2);
                        boolean isDef = (flags & VmsObjParser.GSY_M_DEF) != 0;
                        int p = q + 4;
                        int psIdx = -1;
                        long val = 0;
                        if (isDef) {
                            if (p + 5 > recEnd) {
                                break;
                            }
                            psIdx = data[p] & 0xff;
                            val = u32(data, p + 1);
                            p += 5;
                            if (sub == VmsObjParser.GSD_C_EPM) {
                                p += 2;
                            }
                        }
                        if (p >= recEnd) {
                            break;
                        }
                        int nlen = data[p++] & 0xff;
                        if (nlen == 0 || p + nlen > recEnd) {
                            break;
                        }
                        String name = new String(data, p, nlen, StandardCharsets.US_ASCII);
                        out.add(new VmsObjParser.Symbol(name, dtype, flags, psIdx, val, isDef, sub == VmsObjParser.GSD_C_EPM));
                        q = p + nlen;
                    } else if (sub == VmsObjParser.GSD_C_PSC) {
                        if (q + 9 > recEnd) {
                            break;
                        }
                        int nlen = data[q + 8] & 0xff;
                        q = q + 9 + nlen;
                    } else {
                        break;
                    }
                }
            }
            pos = recEnd + (rlen & 1);
        }
    }

    private static String readCountedString(byte[] data, int off, int maxLen) {
        if (off >= data.length) {
            return "";
        }
        int len = data[off] & 0xff;
        if (len == 0 || len > maxLen || off + 1 + len > data.length) {
            return "";
        }
        for (int i = 0; i < len; i++) {
            int c = data[off + 1 + i] & 0xff;
            if (c < 0x20 || c > 0x7e) {
                return "";
            }
        }
        return new String(data, off + 1, len, StandardCharsets.US_ASCII).trim();
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static long u32(byte[] b, int off) {
        return ((long) (b[off] & 0xff))
            | (((long) (b[off + 1] & 0xff)) << 8)
            | (((long) (b[off + 2] & 0xff)) << 16)
            | (((long) (b[off + 3] & 0xff)) << 24);
    }
}
