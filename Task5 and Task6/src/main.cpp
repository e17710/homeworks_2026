#include <seal/seal.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

constexpr std::size_t kInputSide = 4;
constexpr std::size_t kKernelSide = 3;
constexpr std::size_t kOutputSide = 2;
constexpr std::size_t kPolyModulusDegree = 4096;

using Input = std::array<std::int64_t, kInputSide * kInputSide>;
using Kernel = std::array<std::int64_t, kKernelSide * kKernelSide>;
using Output = std::array<std::int64_t, kOutputSide * kOutputSide>;

constexpr Input kInput{
    1, 2, 3, 4,
    5, 6, 7, 8,
    9, 10, 11, 12,
    13, 14, 15, 16
};

// All nine coefficients are non-zero so the nine-offset lower bound applies.
constexpr Kernel kKernel{
    1, -2, 3,
    -1, 2, -3,
    2, 1, -1
};

constexpr Output kKnownExpected{9, 11, 17, 19};
constexpr std::array<std::size_t, 4> kOutputSlots{0, 1, 4, 5};

void require(bool condition, const std::string &message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::uint64_t encode_signed(std::int64_t value, std::uint64_t modulus)
{
    if (value >= 0) {
        return static_cast<std::uint64_t>(value) % modulus;
    }
    const auto magnitude = static_cast<std::uint64_t>(-value) % modulus;
    return magnitude == 0 ? 0 : modulus - magnitude;
}

std::int64_t decode_signed(std::uint64_t value, std::uint64_t modulus)
{
    return value > modulus / 2
        ? static_cast<std::int64_t>(value) - static_cast<std::int64_t>(modulus)
        : static_cast<std::int64_t>(value);
}

Output clear_convolution(const Input &input, const Kernel &kernel)
{
    Output result{};
    for (std::size_t out_row = 0; out_row < kOutputSide; ++out_row) {
        for (std::size_t out_col = 0; out_col < kOutputSide; ++out_col) {
            std::int64_t sum = 0;
            for (std::size_t kernel_row = 0; kernel_row < kKernelSide; ++kernel_row) {
                for (std::size_t kernel_col = 0; kernel_col < kKernelSide; ++kernel_col) {
                    const auto input_index =
                        (out_row + kernel_row) * kInputSide + out_col + kernel_col;
                    const auto kernel_index = kernel_row * kKernelSide + kernel_col;
                    sum += input[input_index] * kernel[kernel_index];
                }
            }
            result[out_row * kOutputSide + out_col] = sum;
        }
    }
    return result;
}

seal::Plaintext encode_mask(
    const std::vector<std::pair<std::size_t, std::int64_t>> &entries,
    std::size_t slot_count,
    std::uint64_t plain_modulus,
    const seal::BatchEncoder &batch_encoder)
{
    std::vector<std::uint64_t> slots(slot_count, 0);
    for (const auto &[slot, value] : entries) {
        require(slot < slot_count, "plaintext mask slot is out of range");
        slots[slot] = encode_signed(value, plain_modulus);
    }

    seal::Plaintext plaintext;
    batch_encoder.encode(slots, plaintext);
    return plaintext;
}

class CountedRotator {
public:
    CountedRotator(const seal::Evaluator &evaluator, const seal::GaloisKeys &galois_keys)
        : evaluator_(evaluator), galois_keys_(galois_keys)
    {}

    seal::Ciphertext rotate(const seal::Ciphertext &input, int steps)
    {
        seal::Ciphertext output;
        evaluator_.rotate_rows(input, steps, galois_keys_, output);
        ++count_;
        return output;
    }

    std::size_t count() const
    {
        return count_;
    }

private:
    const seal::Evaluator &evaluator_;
    const seal::GaloisKeys &galois_keys_;
    std::size_t count_{0};
};

seal::Ciphertext direct_convolution(
    const seal::Ciphertext &encrypted_input,
    const Kernel &kernel,
    std::size_t slot_count,
    std::uint64_t plain_modulus,
    const seal::BatchEncoder &batch_encoder,
    const seal::Evaluator &evaluator,
    CountedRotator &rotator)
{
    seal::Ciphertext result;
    bool result_initialized = false;

    for (std::size_t kernel_row = 0; kernel_row < kKernelSide; ++kernel_row) {
        for (std::size_t kernel_col = 0; kernel_col < kKernelSide; ++kernel_col) {
            const auto kernel_index = kernel_row * kKernelSide + kernel_col;
            const auto offset = static_cast<int>(kernel_row * kInputSide + kernel_col);

            seal::Ciphertext term =
                offset == 0 ? encrypted_input : rotator.rotate(encrypted_input, offset);

            std::vector<std::pair<std::size_t, std::int64_t>> entries;
            entries.reserve(kOutputSlots.size());
            for (const auto slot : kOutputSlots) {
                entries.emplace_back(slot, kernel[kernel_index]);
            }
            const auto mask =
                encode_mask(entries, slot_count, plain_modulus, batch_encoder);
            evaluator.multiply_plain_inplace(term, mask);

            if (!result_initialized) {
                result = std::move(term);
                result_initialized = true;
            } else {
                evaluator.add_inplace(result, term);
            }
        }
    }

    return result;
}

seal::Ciphertext bsgs_convolution(
    const seal::Ciphertext &encrypted_input,
    const Kernel &kernel,
    std::size_t slot_count,
    std::uint64_t plain_modulus,
    const seal::BatchEncoder &batch_encoder,
    const seal::Evaluator &evaluator,
    CountedRotator &rotator)
{
    // Baby steps are shared by all three kernel rows.
    std::array<seal::Ciphertext, kKernelSide> baby_steps{
        encrypted_input,
        rotator.rotate(encrypted_input, 1),
        rotator.rotate(encrypted_input, 2)
    };

    seal::Ciphertext result;
    bool result_initialized = false;

    for (std::size_t kernel_row = 0; kernel_row < kKernelSide; ++kernel_row) {
        seal::Ciphertext row_sum;
        bool row_initialized = false;

        for (std::size_t kernel_col = 0; kernel_col < kKernelSide; ++kernel_col) {
            const auto kernel_index = kernel_row * kKernelSide + kernel_col;

            // The mask is shifted right by the giant-step amount. After the
            // row sum is rotated left, its four values land in output slots.
            std::vector<std::pair<std::size_t, std::int64_t>> entries;
            entries.reserve(kOutputSlots.size());
            for (const auto output_slot : kOutputSlots) {
                entries.emplace_back(
                    output_slot + kernel_row * kInputSide,
                    kernel[kernel_index]);
            }
            const auto mask =
                encode_mask(entries, slot_count, plain_modulus, batch_encoder);

            seal::Ciphertext term;
            evaluator.multiply_plain(baby_steps[kernel_col], mask, term);
            if (!row_initialized) {
                row_sum = std::move(term);
                row_initialized = true;
            } else {
                evaluator.add_inplace(row_sum, term);
            }
        }

        if (kernel_row != 0) {
            row_sum = rotator.rotate(
                row_sum, static_cast<int>(kernel_row * kInputSide));
        }

        if (!result_initialized) {
            result = std::move(row_sum);
            result_initialized = true;
        } else {
            evaluator.add_inplace(result, row_sum);
        }
    }

    return result;
}

std::vector<std::int64_t> decrypt_slots(
    const seal::Ciphertext &ciphertext,
    std::uint64_t plain_modulus,
    seal::Decryptor &decryptor,
    const seal::BatchEncoder &batch_encoder)
{
    seal::Plaintext plaintext;
    decryptor.decrypt(ciphertext, plaintext);

    std::vector<std::uint64_t> unsigned_slots;
    batch_encoder.decode(plaintext, unsigned_slots);

    std::vector<std::int64_t> signed_slots;
    signed_slots.reserve(unsigned_slots.size());
    std::transform(
        unsigned_slots.begin(),
        unsigned_slots.end(),
        std::back_inserter(signed_slots),
        [plain_modulus](std::uint64_t value) {
            return decode_signed(value, plain_modulus);
        });
    return signed_slots;
}

Output extract_and_validate_output(const std::vector<std::int64_t> &slots)
{
    require(slots.size() >= kInput.size(), "decoded slot vector is unexpectedly small");

    Output output{};
    for (std::size_t index = 0; index < kOutputSlots.size(); ++index) {
        output[index] = slots[kOutputSlots[index]];
    }

    for (std::size_t slot = 0; slot < kInput.size(); ++slot) {
        const bool is_output_slot =
            std::find(kOutputSlots.begin(), kOutputSlots.end(), slot) != kOutputSlots.end();
        if (!is_output_slot) {
            require(
                slots[slot] == 0,
                "boundary masking failed: non-output slot " + std::to_string(slot) +
                    " contains " + std::to_string(slots[slot]));
        }
    }
    return output;
}

template <std::size_t Rows, std::size_t Cols, typename Values>
void print_matrix(const std::string &title, const Values &values)
{
    std::cout << title << '\n';
    for (std::size_t row = 0; row < Rows; ++row) {
        std::cout << "  [";
        for (std::size_t col = 0; col < Cols; ++col) {
            if (col != 0) {
                std::cout << ", ";
            }
            std::cout << std::setw(3) << values[row * Cols + col];
        }
        std::cout << " ]\n";
    }
}

} // namespace

int main()
{
    try {
        seal::EncryptionParameters parameters(seal::scheme_type::bfv);
        parameters.set_poly_modulus_degree(kPolyModulusDegree);
        parameters.set_coeff_modulus(seal::CoeffModulus::BFVDefault(kPolyModulusDegree));
        parameters.set_plain_modulus(
            seal::PlainModulus::Batching(kPolyModulusDegree, 20));

        const seal::SEALContext context(parameters);
        const auto context_data = context.key_context_data();
        require(context_data != nullptr, "SEAL rejected the encryption parameters");
        require(
            context_data->qualifiers().using_batching,
            "selected BFV parameters do not support batching");

        seal::KeyGenerator key_generator(context);
        const auto secret_key = key_generator.secret_key();
        seal::PublicKey public_key;
        key_generator.create_public_key(public_key);

        // Direct uses all listed steps; BSGS only uses 1, 2, 4, and 8.
        const std::vector<int> rotation_steps{1, 2, 4, 5, 6, 8, 9, 10};
        seal::GaloisKeys galois_keys;
        key_generator.create_galois_keys(rotation_steps, galois_keys);

        const seal::BatchEncoder batch_encoder(context);
        const seal::Encryptor encryptor(context, public_key);
        const seal::Evaluator evaluator(context);
        seal::Decryptor decryptor(context, secret_key);

        const auto slot_count = batch_encoder.slot_count();
        const auto plain_modulus = parameters.plain_modulus().value();
        require(slot_count >= kInput.size(), "not enough BFV batching slots");

        std::vector<std::uint64_t> input_slots(slot_count, 0);
        for (std::size_t index = 0; index < kInput.size(); ++index) {
            input_slots[index] = encode_signed(kInput[index], plain_modulus);
        }
        seal::Plaintext plain_input;
        batch_encoder.encode(input_slots, plain_input);

        seal::Ciphertext encrypted_input;
        encryptor.encrypt(plain_input, encrypted_input);

        const auto expected = clear_convolution(kInput, kKernel);
        require(expected == kKnownExpected, "built-in plaintext reference is incorrect");

        CountedRotator direct_rotator(evaluator, galois_keys);
        auto direct_ciphertext = direct_convolution(
            encrypted_input,
            kKernel,
            slot_count,
            plain_modulus,
            batch_encoder,
            evaluator,
            direct_rotator);

        CountedRotator bsgs_rotator(evaluator, galois_keys);
        auto bsgs_ciphertext = bsgs_convolution(
            encrypted_input,
            kKernel,
            slot_count,
            plain_modulus,
            batch_encoder,
            evaluator,
            bsgs_rotator);

        const auto direct_slots =
            decrypt_slots(direct_ciphertext, plain_modulus, decryptor, batch_encoder);
        const auto bsgs_slots =
            decrypt_slots(bsgs_ciphertext, plain_modulus, decryptor, batch_encoder);
        const auto direct_output = extract_and_validate_output(direct_slots);
        const auto bsgs_output = extract_and_validate_output(bsgs_slots);

        require(direct_output == expected, "direct encrypted convolution is incorrect");
        require(bsgs_output == expected, "BSGS encrypted convolution is incorrect");
        require(direct_output == bsgs_output, "the two encrypted paths disagree");
        require(direct_rotator.count() == 8, "direct path did not use exactly 8 rotations");
        require(bsgs_rotator.count() == 4, "BSGS path did not use exactly 4 rotations");
        const auto direct_noise_budget =
            decryptor.invariant_noise_budget(direct_ciphertext);
        const auto bsgs_noise_budget =
            decryptor.invariant_noise_budget(bsgs_ciphertext);
        require(direct_noise_budget > 0, "direct result has no remaining noise budget");
        require(bsgs_noise_budget > 0, "BSGS result has no remaining noise budget");

        std::cout << "Microsoft SEAL BFV packed convolution\n";
        std::cout << "poly_modulus_degree: " << kPolyModulusDegree << '\n';
        std::cout << "plain_modulus:       " << plain_modulus << '\n';
        std::cout << "batch slots:         " << slot_count << "\n\n";

        print_matrix<4, 4>("Input (4x4):", kInput);
        print_matrix<3, 3>("Kernel (3x3):", kKernel);
        print_matrix<2, 2>("Clear result:", expected);
        print_matrix<2, 2>("Direct encrypted result:", direct_output);
        print_matrix<2, 2>("BSGS encrypted result:", bsgs_output);

        std::cout << "\nRotation count\n";
        std::cout << "  direct: " << direct_rotator.count() << '\n';
        std::cout << "  BSGS:   " << bsgs_rotator.count() << '\n';
        std::cout << "  lower bound for 9 non-zero offsets: ceil(log2(9)) = 4\n";
        std::cout << "\nRemaining noise budget\n";
        std::cout << "  direct: " << direct_noise_budget << " bits\n";
        std::cout << "  BSGS:   " << bsgs_noise_budget << " bits\n";
        std::cout << "\nPASS: exact results, boundary masks, and rotation counts verified.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
