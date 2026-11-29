# NPSN-INTEL OMEGA X — Public OSINT Edition

Investigasi jejak informasi institusi berbasis NPSN. Tidak membutuhkan API key, token, atau konektor API. Tool menggunakan hasil pencarian web publik (DuckDuckGo HTML dan Bing RSS) dan menghasilkan laporan TXT, JSON, CSV, serta HTML.

## Fitur
- Pencarian bertingkat dengan variasi NPSN dan nama sekolah.
- Target pencarian: profil institusi, referensi pemerintah, akreditasi, fasilitas, pejabat institusi yang dipublikasikan, berita, dokumen publik, arsip/jejak historis, domain, dan pemberitahuan insiden.
- Dua sumber mesin pencari publik, deduplikasi URL, indikator paparan yang disamarkan, laporan multi-format.
- Input NPSN sekali untuk langsung memulai. Nama sekolah opsional.
- Self-test dan pengaturan jumlah pekerja.

## Termux / Linux
```bash
pkg update -y && pkg upgrade -y
pkg install python git -y
git clone https://github.com/CrNazamOfficial/Osint.git
cd Osint
pip install -r requirements.txt
python main.py
```

Atau langsung:
```bash
python main.py --npsn 12345678
```

Nama sekolah opsional:
```bash
python main.py --npsn 12345678 --school "Nama Sekolah"
```

Tes instalasi:
```bash
python main.py --self-test
```

## Output
Semua laporan masuk ke `output/` dalam format `.txt`, `.json`, `.csv`, dan `.html`.

## Batas kemampuan yang dinyatakan secara jujur
- NPSN adalah identitas institusi, bukan kredensial untuk membuka database privat.
- Tool ini tidak membobol login, mengeksploitasi sistem, mengakses akun, mengunduh dump kebocoran, atau mengambil identitas siswa/orang tua dari sumber bocor.
- Indikasi paparan hanya petunjuk untuk diverifikasi oleh pihak berwenang. Cuplikan yang terdeteksi mengandung istilah sensitif disamarkan.
- Daftar siswa yang sah dimiliki sekolah dapat diaudit secara lokal melalui proses terpisah; jangan mengunggah roster atau data anak ke GitHub.
- Mesin pencari bisa membatasi permintaan, mengubah struktur halaman, atau tidak mengindeks suatu sumber. Hasil tidak dijamin lengkap dan tidak selalu mutakhir.

## Keamanan repositori
Jangan commit laporan hasil, daftar siswa, data wali, kredensial, atau dokumen internal. File output dan CSV diabaikan oleh `.gitignore`.
