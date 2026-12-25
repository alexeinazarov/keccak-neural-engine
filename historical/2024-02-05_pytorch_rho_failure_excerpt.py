import torch

def rotate_left_pytorch(lanes, shift_amounts):
    """
    Rotate lanes left by shift_amounts bits using PyTorch bitwise operations, without conditionals.
    
    lanes: A tensor of shape (5, 5, 8) representing 25 64-bit words as uint8.
    shift_amounts: A tensor of shape (5, 5) with the number of bits to rotate left by for each lane.
    """
    # Expand shift amounts for byte and bit shifts
    byte_shifts = (shift_amounts // 8).view(5, 5, 1).expand(-1, -1, 8)
    bit_shifts = (shift_amounts % 8).view(5, 5, 1).expand(-1, -1, 8)

    # Rotate bytes
    rotated_bytes = torch.roll(lanes, -byte_shifts, dims=2)

    # Prepare for bit rotations
    left_shifted = torch.bitwise_left_shift(rotated_bytes, bit_shifts)
    right_shifted = torch.bitwise_right_shift(torch.roll(rotated_bytes, -1, dims=2), 8 - bit_shifts)

    # Combine left and right shifted parts
    result = torch.bitwise_or(left_shifted, right_shifted)

    return result

# Define the Rho rotation constants for each lane in the 5x5 state matrix
rho_shifts = torch.tensor([
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14]
], dtype=torch.int64)

# Example state matrix initialization (5x5x8 tensor for 25 lanes, each represented as 8 bytes)
state_example = torch.randint(0, 256, (5, 5, 8), dtype=torch.uint8)

# Apply the Rho function to the state matrix
rotated_state_example = rotate_left_pytorch(state_example, rho_shifts)
print(rotated_state_example)

