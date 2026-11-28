#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

using namespace std;
using Clock = chrono::steady_clock;
using Bytes = std::vector<unsigned char>;

// В свой .cpp скопируйте #include <vector>, строку using Bytes выше
// и объявление своей функции. Вместо точки с запятой напишите тело функции.
// output уже имеет размер input. Каждый вызов обрабатывает новое сообщение.
void chacha20(const Bytes& input, Bytes& output, const Bytes& key, const Bytes& iv);
void trivium(const Bytes& input, Bytes& output, const Bytes& key, const Bytes& iv);
void hc128(const Bytes& input, Bytes& output, const Bytes& key, const Bytes& iv);
void rabbit(const Bytes& input, Bytes& output, const Bytes& key, const Bytes& iv);

using Cipher = void(const Bytes&, Bytes&, const Bytes&, const Bytes&);

const int SERIES = 8;
const double MIN_BATCH_US = 10000.0;  // Подбираем повторы примерно на 10 мс или дольше.
const double BYTES_PER_MIB = 1024.0 * 1024.0;

struct Method {
    string name;
    Cipher* encrypt;  // Здесь хранится функция из соответствующего файла methods/.
    Bytes key;
    Bytes iv;
};

bool readFile(const string& path, Bytes& data) {
    ifstream file(path, ios::binary | ios::ate);  // При открытии встаём в конец файла.
    if (!file) {
        return false;
    }
    streamoff size = file.tellg();
    if (size < 0 || static_cast<uintmax_t>(size) > data.max_size()) {
        return false;
    }
    data.resize(static_cast<size_t>(size));
    file.seekg(0);
    if (!data.empty()) {
        file.read(reinterpret_cast<char*>(data.data()), size);
    }
    return bool(file);
}

// Читаем байты контрольного примера: каждые две цифры задают один байт.
Bytes fromHex(const string& text) {
    Bytes bytes;
    for (size_t i = 0; i < text.size(); i += 2) {
        bytes.push_back(static_cast<unsigned char>(stoi(text.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

bool checkExample(const Method& method) {
    Bytes key(method.key.size(), 0), iv(method.iv.size(), 0);
    Bytes plain(16, 0), expected;
    if (method.name == "ChaCha20") {
        // RFC 8439, 2.3.2. Первый блок имеет номер 1.
        for (size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<unsigned char>(i);
        }
        iv[3] = 9;
        iv[7] = 0x4a;
        expected = fromHex("10f1e7e4d13b5915500fdd1fa32071c4");
    } else if (method.name == "Trivium") {
        // eSTREAM, ключ и IV по 80 бит, Set 6, vector 0.
        key = fromHex("0053a6f94c9ff24598eb");
        iv = fromHex("0d74db42a91077de45ac");
        expected = fromHex("f4cd954a717f26a7d6930830c4e7cf08");
    } else if (method.name == "HC-128") {
        // Hongjun Wu, The Stream Cipher HC-128, приложение A.
        iv[0] = 1;
        expected = fromHex("d59318c058e9dbb798ec658f04661764");
    } else if (method.name == "Rabbit") {
        // RFC 4503, A.2, байты в порядке eSTREAM.
        iv = fromHex("597e26c175f573c3");
        expected = fromHex("6d7d012292ccdce0e2120058b94ecd1f");
    }
    Bytes result(plain.size());
    method.encrypt(plain, result, key, iv);
    if (result != expected) {
        cerr << "FAIL: " << method.name << " does not match the test vector.\n";
        return false;
    }
    return true;
}

bool checkRoundTrips(const vector<Method>& methods, const Bytes& data, const string& file) {
    for (const Method& method : methods) {
        Bytes encrypted(data.size()), restored(data.size());
        method.encrypt(data, encrypted, method.key, method.iv);
        if (encrypted.size() == data.size()) {
            method.encrypt(encrypted, restored, method.key, method.iv);
        }
        if (encrypted.size() != data.size() || restored != data) {
            cerr << "Round-trip FAIL: " << method.name << " on " << file << '\n';
            return false;
        }
    }
    return true;
}

// Наблюдаем один байт результата после каждого вызова, в том числе при оптимизации.
volatile uint8_t observedByte = 0;

double timeBatch(const Method& method, const Bytes& data, Bytes& output, int repeats) {
    auto start = Clock::now();
    for (int i = 0; i < repeats; ++i) {
        method.encrypt(data, output, method.key, method.iv);
        if (!output.empty()) {
            observedByte = output.back();
        }
    }
    auto finish = Clock::now();
    return chrono::duration<double, micro>(finish - start).count();
}

vector<double> measure(const vector<Method>& methods, const Bytes& data) {
    Bytes output(data.size());
    vector<int> repeats(methods.size(), 1);
    vector<vector<double>> samples(methods.size());

    // Прогрев и подбор числа повторов. Короткий вызов трудно точно измерить отдельно.
    for (size_t m = 0; m < methods.size(); ++m) {
        while (timeBatch(methods[m], data, output, repeats[m]) < MIN_BATCH_US) {
            repeats[m] *= 2;
        }
    }

    for (int round = 0; round < SERIES; ++round) {
        for (size_t place = 0; place < methods.size(); ++place) {
            // В следующей серии первым выступает следующий метод.
            size_t m = (round + place) % methods.size();
            double batchTime = timeBatch(methods[m], data, output, repeats[m]);
            samples[m].push_back(batchTime / repeats[m]);
        }
    }

    vector<double> times;
    for (vector<double>& row : samples) {
        sort(row.begin(), row.end());
        // При восьми сериях медиана — среднее четвёртого и пятого значений.
        size_t leftMiddle = (row.size() - 1) / 2;
        size_t rightMiddle = row.size() / 2;
        times.push_back((row[leftMiddle] + row[rightMiddle]) / 2.0);
    }
    return times;  // Микросекунды на одно шифрование, по порядку методов.
}

void printResults(const vector<Method>& methods, const vector<double>& times, double bytes) {
    cout << left << setw(13) << "method" << right << setw(14) << "time (us)"
         << setw(14) << "MiB/s" << '\n';
    size_t best = 0;
    for (size_t m = 0; m < methods.size(); ++m) {
        double seconds = times[m] / 1000000.0;
        double speed = (bytes / BYTES_PER_MIB) / seconds;
        cout << left << setw(13) << methods[m].name << right << fixed
             << setw(14) << setprecision(3) << times[m]
             << setw(14) << setprecision(2) << speed << '\n';
        if (times[m] < times[best]) {
            best = m;
        }
    }
    cout << "best: " << methods[best].name << '\n';
}

int main(int argc, char* argv[]) {
    // Когда функция готова, снимите // со строки с её названием.
    vector<Method> methods = {
        // {"ChaCha20", chacha20, Bytes(32, 0x37), Bytes(12, 0)},
        // {"Trivium",  trivium,  Bytes(10, 0x37), Bytes(10, 0)},
        // {"HC-128",   hc128,    Bytes(16, 0x37), Bytes(16, 0)},
        // {"Rabbit",   rabbit,   Bytes(16, 0x37), Bytes(8, 0)},
    };
    if (methods.empty()) {
        cout << "No methods connected. Uncomment a method in main.cpp after implementing it.\n";
        return 0;
    }
    for (const Method& method : methods) {
        if (!checkExample(method)) {
            return 1;
        }
    }

    vector<string> files = {
        "datasets/01_message_63B.txt",      "datasets/02_log_4KiB.txt",
        "datasets/03_log_1MiB.txt",         "datasets/04_zeros_1MiB.bin",
        "datasets/05_random_1MiB.bin",      "datasets/06_random_8MiB.bin"
    };
    if (argc > 1) {  // Можно передать свои файлы через пробел.
        files.clear();
        for (int i = 1; i < argc; ++i) {
            files.push_back(argv[i]);
        }
    }

    vector<double> totals(methods.size(), 0.0);
    double totalBytes = 0;
    for (const string& file : files) {
        Bytes data;
        if (!readFile(file, data)) {
            cerr << "Cannot read " << file << ". Run from the project folder or pass file paths.\n";
            return 1;
        }
        if (!checkRoundTrips(methods, data, file)) {
            return 1;
        }

        cout << "\n" << file << "  (" << data.size() << " bytes)\n";
        vector<double> times = measure(methods, data);
        printResults(methods, times, static_cast<double>(data.size()));
        for (size_t m = 0; m < methods.size(); ++m) {
            totals[m] += times[m];
        }
        totalBytes += static_cast<double>(data.size());
    }

    cout << "\nOVERALL (each file once, sum of median times)\n";
    printResults(methods, totals, totalBytes);
    return 0;
}
