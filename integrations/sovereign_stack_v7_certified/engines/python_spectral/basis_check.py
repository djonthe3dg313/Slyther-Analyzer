import math

def verify_orthonormal_basis_2x2(theta: float) -> float:
    c, s = math.cos(theta), math.sin(theta)
    u = [[c, -s], [s, c]]
    ut = [[c, s], [-s, c]]
    prod = [[sum(u[i][k] * ut[k][j] for k in range(2)) for j in range(2)] for i in range(2)]
    return max(abs(prod[0][0] - 1.0), abs(prod[1][1] - 1.0), abs(prod[0][1]), abs(prod[1][0]))

if __name__ == "__main__":
    err = verify_orthonormal_basis_2x2(0.37)
    print(f"orthogonality_residual={err:.3e}")
